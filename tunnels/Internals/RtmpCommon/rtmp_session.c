#include "rtmp_session.h"

#include "buffer_budget.h"
#include "rtmp_credit.h"
#include "wmem.h"
#include "ww-rtmp-engine.h"

#include <assert.h>
#include <string.h>

enum
{
    kPendingBytes     = 1024 * 1024,
    kPendingCharge    = 2 * kPendingBytes,
    kPendingEntries   = 1024,
    kControlAllowance = 8192,
};

static_assert((int) RTMP_WIRE_BODY_MAX == kRtmpMaxMessageSize, "RTMP message cap must match codec");
static_assert(RTMP_SESSION_WIRE_MAX == kRtmpOutChunkSize + kRtmpMaxChunkHeaderSize,
              "RTMP wire chunk cap must match engine");
static_assert((int) RTMP_SESSION_WIRE_MAX >= kRtmpMaxHandshakeOutput, "RTMP wire queue must hold the handshake");
static_assert((int) RTMP_SESSION_APP_MAX == kRtmpMaxAppLength &&
                  (int) RTMP_SESSION_STREAM_MAX == kRtmpMaxStreamLength &&
                  (int) RTMP_SESSION_URL_MAX == kRtmpMaxUrlLength,
              "RTMP settings must match engine capacities");

typedef enum
{
    kClientUnstarted,
    kNegotiating,
    kPublishPending,
    kActive,
    kPeerClosed,
    kFailed,
} session_phase_t;

typedef struct rtmp_entry
{
    struct rtmp_entry *next;
    size_t             length;
    size_t             offset;
    bool               handshake;
    uint8_t            bytes[];
} rtmp_entry_t;

typedef struct
{
    buffer_budget_t budget;
    size_t          entries;
} rtmp_retention_t;

typedef struct
{
    rtmp_entry_t     *head;
    rtmp_entry_t     *tail;
    rtmp_retention_t *retention;
} rtmp_queue_t;

struct rtmp_session
{
    ww_rtmp_engine_t *engine;
    session_phase_t   phase;
    bool              server;
    bool              receive_only;
    size_t            block_size;
    uint32_t          stream_id;
    rtmp_credit_t     credit;
    rtmp_retention_t  tx;
    rtmp_retention_t  rx;
    rtmp_retention_t  control;
    rtmp_queue_t      decoded;
    rtmp_queue_t      startup;
    rtmp_queue_t      wire_data;
    rtmp_queue_t      wire_control;
};

/* Encoded output, decoded application bytes and controls have independent
 * owners. The session never retains an input span after the codec returns. */
static rtmp_entry_t *queueAppend(rtmp_queue_t *queue, size_t length)
{
    assert(length > 0 && length <= kPendingBytes);
    rtmp_retention_t *retention = queue->retention;
    const size_t      charge    = sizeof(rtmp_entry_t) + length;
    if (retention->entries == kPendingEntries ||
        ! bufferbudgetTryAcquire(&retention->budget, (buffer_budget_cost_t) {length, charge}))
        return NULL;

    rtmp_entry_t *entry = memoryAllocate(charge);
    *entry              = (rtmp_entry_t) {.length = length};
    if (queue->tail != NULL)
        queue->tail->next = entry;
    else
        queue->head = entry;
    queue->tail = entry;
    ++retention->entries;
    return entry;
}

static bool queueCopy(rtmp_queue_t *queue, const uint8_t *bytes, size_t length)
{
    if (length == 0)
        return true;
    rtmp_entry_t *entry = queueAppend(queue, length);
    if (entry == NULL)
        return false;
    memcpy(entry->bytes, bytes, length);
    return true;
}

static size_t queuePeek(const rtmp_queue_t *queue)
{
    return queue->head == NULL ? 0 : queue->head->length - queue->head->offset;
}

static size_t queueTake(rtmp_queue_t *queue, uint8_t *dst, size_t capacity)
{
    const size_t remaining = queuePeek(queue);
    const size_t count     = capacity < remaining ? capacity : remaining;
    if (! count)
        return 0;
    rtmp_entry_t *entry = queue->head;
    if (dst)
        memcpy(dst, entry->bytes + entry->offset, count);
    entry->offset += count;
    bufferbudgetReleaseBytes(&queue->retention->budget, count);
    if (entry->offset == entry->length)
    {
        --queue->retention->entries;
        queue->head = entry->next;
        if (! queue->head)
            queue->tail = NULL;
        bufferbudgetReleaseCharge(&queue->retention->budget, sizeof(*entry) + entry->length);
        memoryFree(entry);
    }
    return count;
}

static void queueDestroy(rtmp_queue_t *queue)
{
    while (queueTake(queue, NULL, SIZE_MAX) != 0)
    {
    }
}

static int captureWire(void *context, const void *header, size_t header_size, const void *payload, size_t payload_size,
                       ww_rtmp_output_e kind)
{
    rtmp_session_t *session = context;
    /* Carrier Finish may still leave accepted input to decode. Protocol
     * replies from that finite drain have no surviving carrier. */
    if (session->receive_only)
        return 0;
    if (header_size > RTMP_SESSION_WIRE_MAX || payload_size > RTMP_SESSION_WIRE_MAX - header_size)
        return -1;

    rtmp_queue_t *queue = &session->startup;
    if (kind == kRtmpOutputData)
    {
        assert(session->phase == kActive);
        queue = &session->wire_data;
    }
    else if (session->phase == kActive)
    {
        queue = &session->wire_control;
    }
    rtmp_entry_t *entry = queueAppend(queue, header_size + payload_size);
    if (entry == NULL)
        return -1;
    entry->handshake = kind == kRtmpOutputHandshake;
    memcpy(entry->bytes, header, header_size);
    if (payload_size != 0)
        memcpy(entry->bytes + header_size, payload, payload_size);
    return 0;
}

static int captureData(void *context, const void *body, size_t length, uint32_t timestamp, uint32_t chunk_stream_id,
                       uint32_t message_stream_id)
{
    rtmp_session_t *session = context;
    const uint8_t  *data;
    size_t          size;
    (void) timestamp;
    if (session->phase != kActive || chunk_stream_id != kRtmpDataChunkStream ||
        message_stream_id != session->stream_id || ! rtmpWireDecode(body, length, &data, &size))
        return -1;
    return queueCopy(&session->decoded, data, size) ? 0 : -1;
}

static int captureEvent(void *context, ww_rtmp_event_e event, uint32_t value, uint8_t detail)
{
    rtmp_session_t *session = context;
    switch (event)
    {
    case kRtmpEventPublish:
        if (! session->server || session->phase != kNegotiating)
            return -1;
        session->phase = kPublishPending;
        return 0;
    case kRtmpEventReady:
        if (value == 0 || session->phase != (session->server ? kPublishPending : kNegotiating))
            return -1;
        session->phase     = kActive;
        session->stream_id = value;
        return 0;
    case kRtmpEventAck:
        return rtmpCreditReceiveAck(&session->credit, value) ? 0 : -1;
    case kRtmpEventBandwidth:
        return rtmpCreditSetBandwidth(&session->credit, value, detail) ? 0 : -1;
    }
    return -1;
}

static bool sessionCheck(rtmp_session_t *session, bool ok)
{
    if (! ok)
        session->phase = kFailed;
    return ok;
}

rtmp_session_t *rtmpSessionCreate(bool server, const char *app, const char *stream, const char *tc_url,
                                  size_t block_size, uint32_t peer_bandwidth_window)
{
    if (block_size == 0 || block_size > RTMP_SESSION_DATA_MAX || peer_bandwidth_window < RTMP_SESSION_PEER_WINDOW_MIN ||
        peer_bandwidth_window > RTMP_SESSION_PEER_WINDOW_MAX)
        return NULL;

    static const ww_rtmp_engine_callbacks_t callbacks = {
        .send  = captureWire,
        .data  = captureData,
        .event = captureEvent,
    };
    rtmp_session_t *session = memoryAllocateZero(sizeof(*session));
    session->phase          = server ? kNegotiating : kClientUnstarted;
    session->server         = server;
    session->block_size     = block_size;
    /* A reverse ACK can follow a window of data after we pause reads at high water. */
    const size_t rx_bytes = RTMP_SESSION_HIGH_WATER + peer_bandwidth_window;
    const size_t rx_limit = rx_bytes > kPendingBytes ? rx_bytes : kPendingBytes;
    bufferbudgetInit(&session->tx.budget, (buffer_budget_cost_t) {kPendingBytes, kPendingCharge});
    bufferbudgetInit(&session->rx.budget, (buffer_budget_cost_t) {rx_limit, 2 * rx_limit});
    bufferbudgetInit(&session->control.budget, (buffer_budget_cost_t) {kControlAllowance, 2 * kControlAllowance});
    session->startup.retention      = &session->tx;
    session->wire_data.retention    = &session->tx;
    session->wire_control.retention = &session->control;
    session->decoded.retention      = &session->rx;
    session->engine = wwRtmpEngineCreate(server, app, stream, tc_url, peer_bandwidth_window, &callbacks, session);
    if (session->engine == NULL)
    {
        memoryFree(session);
        return NULL;
    }
    return session;
}

void rtmpSessionDestroy(rtmp_session_t *session)
{
    wwRtmpEngineDestroy(session->engine);
    queueDestroy(&session->decoded);
    queueDestroy(&session->startup);
    queueDestroy(&session->wire_data);
    queueDestroy(&session->wire_control);
    bufferbudgetAssertEmpty(&session->tx.budget);
    bufferbudgetAssertEmpty(&session->rx.budget);
    bufferbudgetAssertEmpty(&session->control.budget);
    memoryFree(session);
}

bool rtmpSessionStart(rtmp_session_t *session)
{
    assert(session->phase == kClientUnstarted);
    session->phase = kNegotiating;
    return sessionCheck(session, wwRtmpEngineStart(session->engine) == 0);
}

bool rtmpSessionAccept(rtmp_session_t *session)
{
    assert(session->server && session->phase == kPublishPending);
    return sessionCheck(session, wwRtmpEngineAccept(session->engine) == 0 && session->phase == kActive);
}

size_t rtmpSessionWritableBlock(const rtmp_session_t *session)
{
    return session->phase == kActive && ! session->receive_only && ! session->wire_data.head ? session->block_size : 0;
}

bool rtmpSessionEncode(rtmp_session_t *session, const uint8_t *bytes, size_t length, uint32_t elapsed_ms)
{
    assert(length && length <= rtmpSessionWritableBlock(session));
    const size_t body_max    = RTMP_WIRE_PREFIX_MAX + length;
    const size_t chunk_count = (body_max + kRtmpOutChunkSize - 1) / kRtmpOutChunkSize;
    const size_t wire_max    = body_max + chunk_count * kRtmpMaxChunkHeaderSize;
    const size_t charge_max  = wire_max + chunk_count * sizeof(rtmp_entry_t);

    /* A synchronous write captures a complete message. Check its maximum
     * encoded cost before allowing any callback to append a chunk. */
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&session->tx.budget);
    if (wire_max > kPendingBytes - usage.bytes || charge_max > kPendingCharge - usage.charge ||
        chunk_count > kPendingEntries - session->tx.entries)
        return sessionCheck(session, false);

    /* The codec needs one contiguous AMF envelope. Its bounded scratch is
     * released before the pump consumes this block from the WW cursor. */
    uint8_t     *body    = memoryAllocate(body_max);
    const size_t size    = rtmpWireEncode(bytes, length, body, body_max);
    const bool   encoded = size && wwRtmpEngineSendData(session->engine, body, size, elapsed_ms) == 0;
    memoryFree(body);
    return sessionCheck(session, encoded);
}

bool rtmpSessionReceive(rtmp_session_t *session, const uint8_t *bytes, size_t length, bool final)
{
    assert(length <= RTMP_SESSION_INPUT_SLICE && (length || final));
    assert(! session->receive_only || final);
    session->receive_only = final;
    if (session->phase == kFailed)
        return false;
    if (! length || session->phase == kPeerClosed)
        return sessionCheck(session, ! wwRtmpEngineHasIncompleteData(session->engine));

    assert(session->phase != kClientUnstarted);
    const int result = wwRtmpEngineInput(session->engine, bytes, length);
    if (result == kRtmpInputClosed)
    {
        session->phase = kPeerClosed;
        return true;
    }
    if (result != 0)
        return sessionCheck(session, false);
    const uint32_t window = session->credit.window;
    return sessionCheck(session, final || ! window || wwRtmpEngineAdvertiseWindow(session->engine, window) == 0);
}

bool rtmpSessionPublishPending(const rtmp_session_t *session)
{
    return session->phase == kPublishPending;
}

bool rtmpSessionIsActive(const rtmp_session_t *session)
{
    return session->phase == kActive;
}

bool rtmpSessionPeerClosed(const rtmp_session_t *session)
{
    return session->phase == kPeerClosed;
}

void rtmpSessionDiscardDecoded(rtmp_session_t *session)
{
    queueDestroy(&session->decoded);
}

bool rtmpSessionHasWireData(const rtmp_session_t *session)
{
    return session->wire_data.head != NULL;
}

size_t rtmpSessionDecodedBytes(const rtmp_session_t *session)
{
    return bufferbudgetGetUsage(&session->rx.budget).bytes;
}

static const rtmp_queue_t *wireHead(const rtmp_session_t *session)
{
    if (session->phase == kFailed || session->phase == kPeerClosed)
        return NULL;
    if (session->startup.head != NULL)
    {
        if (session->startup.head->handshake ||
            rtmpCreditCanSend(&session->credit, queuePeek(&session->startup), false))
            return &session->startup;
        return NULL;
    }
    if (session->wire_control.head != NULL &&
        rtmpCreditCanSend(&session->credit, queuePeek(&session->wire_control), false))
        return &session->wire_control;
    if (session->wire_data.head != NULL && rtmpCreditCanSend(&session->credit, queuePeek(&session->wire_data), true))
        return &session->wire_data;
    return NULL;
}

size_t rtmpSessionPeekWire(const rtmp_session_t *session, bool paused)
{
    const rtmp_queue_t *queue = wireHead(session);
    /* A carrier hold stops the data backlog. Handshake and credit
     * traffic can be what the peer needs to clear its own hold. */
    return queue == NULL || (paused && queue == &session->wire_data) ? 0 : queuePeek(queue);
}

bool rtmpSessionNeedsSendCredit(const rtmp_session_t *session)
{
    return session->phase == kActive && session->wire_data.head != NULL && wireHead(session) == NULL;
}

size_t rtmpSessionPeekPlain(const rtmp_session_t *session)
{
    return session->phase != kFailed ? queuePeek(&session->decoded) : 0;
}

size_t rtmpSessionTakeWire(rtmp_session_t *session, uint8_t *dst, size_t capacity, bool *is_data)
{
    const rtmp_queue_t *head = wireHead(session);
    if (is_data != NULL)
        *is_data = false;
    if (head == NULL || capacity < queuePeek(head))
        return 0;

    const size_t size = queuePeek(head);
    if (! head->head->handshake)
        rtmpCreditCommit(&session->credit, size);

    rtmp_queue_t *queue = &session->startup;
    if (head == &session->wire_control)
        queue = &session->wire_control;
    else if (head == &session->wire_data)
    {
        queue = &session->wire_data;
        if (is_data != NULL)
            *is_data = true;
    }
    return queueTake(queue, dst, size);
}

size_t rtmpSessionTakePlain(rtmp_session_t *session, uint8_t *dst, size_t capacity)
{
    return session->phase != kFailed ? queueTake(&session->decoded, dst, capacity) : 0;
}
