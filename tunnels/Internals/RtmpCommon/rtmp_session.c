#include "rtmp_session.h"

#include "buffer_budget.h"
#include "rtmp_credit.h"
#include "wmem.h"
#include "ww-rtmp-engine.h"

#include <assert.h>
#include <string.h>

enum
{
    kInputSlice       = 4096,
    kPendingBytes     = 1024 * 1024,
    kPendingCharge    = 2 * kPendingBytes,
    kPendingEntries   = 1024,
    kSetupAllowance   = 8192,
    kControlAllowance = 8192,
    kMaxDataChunks    = (RTMP_WIRE_BODY_MAX + kRtmpOutChunkSize - 1) / kRtmpOutChunkSize,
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
    rtmp_queue_t      plain;
    rtmp_queue_t      carrier;
    rtmp_queue_t      decoded;
    rtmp_queue_t      startup;
    rtmp_queue_t      wire_data;
    rtmp_queue_t      wire_control;
};

/* Only plaintext reserves space before its cursor for the AMF prefix. The
 * allocation stays charged in full as the logical payload is consumed. */
static rtmp_entry_t *queueAppend(rtmp_queue_t *queue, size_t length, size_t headroom)
{
    assert(length > 0 && length <= kPendingBytes && headroom <= RTMP_WIRE_PREFIX_MAX);
    rtmp_retention_t *retention = queue->retention;
    const size_t      charge    = sizeof(rtmp_entry_t) + headroom + length;
    if (retention->entries == kPendingEntries ||
        ! bufferbudgetTryAcquire(&retention->budget, (buffer_budget_cost_t) {length, charge}))
        return NULL;

    rtmp_entry_t *entry = memoryAllocate(charge);
    *entry              = (rtmp_entry_t) {.length = headroom + length, .offset = headroom};
    if (queue->tail != NULL)
        queue->tail->next = entry;
    else
        queue->head = entry;
    queue->tail = entry;
    ++retention->entries;
    return entry;
}

static bool queueCopy(rtmp_queue_t *queue, const uint8_t *bytes, size_t length, size_t headroom)
{
    if (length == 0)
        return true;
    rtmp_entry_t *entry = queueAppend(queue, length, headroom);
    if (entry == NULL)
        return false;
    memcpy(entry->bytes + entry->offset, bytes, length);
    return true;
}

static size_t queuePeek(const rtmp_queue_t *queue)
{
    return queue->head == NULL ? 0 : queue->head->length - queue->head->offset;
}

/* Engine callbacks can charge output to the same budget as the input. Release
 * consumed bytes and the last entry's slot before decoding its replacement.
 * The backing allocation stays charged until the synchronous call returns. */
static uint8_t *queueBeginRead(rtmp_queue_t *queue, size_t count)
{
    assert(count > 0 && count <= queuePeek(queue));
    rtmp_entry_t *entry = queue->head;
    uint8_t      *bytes = entry->bytes + entry->offset;
    entry->offset += count;
    if (entry->offset == entry->length)
        --queue->retention->entries;
    bufferbudgetReleaseBytes(&queue->retention->budget, count);
    return bytes;
}

static void queueEndRead(rtmp_queue_t *queue)
{
    rtmp_entry_t *entry = queue->head;
    if (entry->offset != entry->length)
        return;

    queue->head = entry->next;
    if (queue->head == NULL)
        queue->tail = NULL;
    bufferbudgetReleaseCharge(&queue->retention->budget, sizeof(*entry) + entry->length);
    memoryFree(entry);
}

static size_t queueTake(rtmp_queue_t *queue, uint8_t *dst, size_t capacity)
{
    const size_t remaining = queuePeek(queue);
    const size_t count     = capacity < remaining ? capacity : remaining;
    if (count == 0)
        return 0;
    const uint8_t *bytes = queueBeginRead(queue, count);
    if (dst != NULL)
        memcpy(dst, bytes, count);
    queueEndRead(queue);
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
    rtmp_entry_t *entry = queueAppend(queue, header_size + payload_size, 0);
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
    return queueCopy(&session->decoded, data, size, 0) ? 0 : -1;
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
    session->plain.retention        = &session->tx;
    session->startup.retention      = &session->tx;
    session->wire_data.retention    = &session->tx;
    session->wire_control.retention = &session->control;
    session->carrier.retention      = &session->rx;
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
    queueDestroy(&session->plain);
    queueDestroy(&session->carrier);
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

bool rtmpSessionQueuePlain(rtmp_session_t *session, const uint8_t *bytes, size_t size)
{
    if (session->phase == kFailed || session->phase == kPeerClosed)
        return false;
    if (size == 0)
        return true;

    // Leave space inside the shared TX budget for framing and startup output.
    const size_t used = bufferbudgetGetUsage(&session->tx.budget).bytes;
    return sessionCheck(session,
                        used <= kPendingBytes - kSetupAllowance && size <= kPendingBytes - kSetupAllowance - used &&
                            session->tx.entries < kPendingEntries - kMaxDataChunks &&
                            queueCopy(&session->plain, bytes, size, RTMP_WIRE_PREFIX_MAX));
}

bool rtmpSessionQueueCarrier(rtmp_session_t *session, const uint8_t *bytes, size_t size)
{
    if (session->phase == kFailed || session->phase == kPeerClosed)
        return false;
    return sessionCheck(session, size <= kPendingBytes && queueCopy(&session->carrier, bytes, size, 0));
}

static bool encodePlain(rtmp_session_t *session, uint32_t timestamp)
{
    size_t length = queuePeek(&session->plain);
    if (length > session->block_size)
        length = session->block_size;

    const size_t body_max    = RTMP_WIRE_PREFIX_MAX + length;
    const size_t chunk_count = (body_max + kRtmpOutChunkSize - 1) / kRtmpOutChunkSize;
    const size_t wire_max    = body_max + chunk_count * kRtmpMaxChunkHeaderSize;
    const size_t charge_max  = wire_max + chunk_count * sizeof(rtmp_entry_t);

    // Reserve the complete emission before entering the writer. Its callbacks
    // only append captured chunks, so no competing admission can use this room.
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(&session->tx.budget);
    if (wire_max > kPendingBytes - (usage.bytes - length) || charge_max > kPendingCharge - usage.charge ||
        chunk_count > kPendingEntries - session->tx.entries)
        return false;

    /* The first block uses the reserved prefix. Later blocks reuse already
     * consumed bytes. The synchronous writer captures each chunk before return. */
    uint8_t      prefix[RTMP_WIRE_PREFIX_MAX];
    const size_t prefix_size = rtmpWireEncodePrefix(length, prefix);
    assert(prefix_size > 0 && session->plain.head->offset >= prefix_size);
    uint8_t *body = queueBeginRead(&session->plain, length) - prefix_size;
    memcpy(body, prefix, prefix_size);
    const int result = wwRtmpEngineSendData(session->engine, body, prefix_size + length, timestamp);
    queueEndRead(&session->plain);
    return result == 0;
}

static bool receiveCarrier(rtmp_session_t *session, bool *progress)
{
    *progress = false;
    if (session->phase == kFailed)
        return false;
    if (session->phase == kPeerClosed)
        return true;

    if (session->phase != kClientUnstarted && session->carrier.head != NULL)
    {
        const size_t   remaining = queuePeek(&session->carrier);
        const size_t   size      = remaining < kInputSlice ? remaining : kInputSlice;
        const uint8_t *input     = queueBeginRead(&session->carrier, size);
        const int      result    = wwRtmpEngineInput(session->engine, input, size);
        queueEndRead(&session->carrier);
        *progress = true;
        if (result == kRtmpInputClosed)
        {
            session->phase = kPeerClosed;
            return true;
        }
        if (result != 0)
            return sessionCheck(session, false);
        const uint32_t window = session->credit.window;
        if (! session->receive_only && window != 0 && wwRtmpEngineAdvertiseWindow(session->engine, window) != 0)
            return sessionCheck(session, false);
    }
    return true;
}

bool rtmpSessionStepReceive(rtmp_session_t *session, bool *progress)
{
    session->receive_only = true;
    if (! receiveCarrier(session, progress))
        return false;
    return sessionCheck(session, *progress || ! wwRtmpEngineHasIncompleteData(session->engine));
}

bool rtmpSessionEncodeNext(rtmp_session_t *session, uint32_t elapsed_ms)
{
    assert(! session->receive_only);
    return session->phase == kActive && session->plain.head != NULL && session->wire_data.head == NULL &&
           sessionCheck(session, encodePlain(session, elapsed_ms));
}

bool rtmpSessionStep(rtmp_session_t *session, uint32_t elapsed_ms, bool *progress)
{
    if (! receiveCarrier(session, progress))
        return false;
    if (rtmpSessionEncodeNext(session, elapsed_ms))
        *progress = true;
    return session->phase != kFailed;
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

bool rtmpSessionHasTxTail(const rtmp_session_t *session)
{
    return session->plain.head != NULL || session->wire_data.head != NULL;
}

size_t rtmpSessionPendingRx(const rtmp_session_t *session)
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
