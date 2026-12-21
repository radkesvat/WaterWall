#include "TlsRecordShapingCommon/record_shaping.h"

typedef struct
{
    sbuf_t  *record;
    uint64_t release_at_ms;
} tls_shaped_record_t;

#define i_type tls_delay_queue_t
#define i_key  uint32_t
#include "stc/queue.h"

#define i_type tls_record_queue_t
#define i_key  tls_shaped_record_t
#define i_opt  c_no_clone
#include "stc/queue.h"

/* Keep the rings out of the line slot when shaping is disabled. A server
 * header commits the oldest padding decision or supplies its own delay. */
struct tlsrecordshaping_storage_s
{
    tls_delay_queue_t  pending_delays;
    tls_delay_queue_t  committed_delays;
    tls_record_queue_t records;
};

/* Every output entry owns nonempty ciphertext. Even one entry per byte
 * leaves room for STC's spare slot and power-of-two rounding. */
static_assert(kTlsRecordShapingQueueHardLimit <= PTRDIFF_MAX / (2 * sizeof(tls_shaped_record_t)),
              "TLS record queue too large");

void tlsrecordshapingOutputQueueInitialize(tlsrecordshaping_output_queue_t *queue, buffer_pool_t *pool)
{
    assert(queue != NULL && pool != NULL);
    *queue = (tlsrecordshaping_output_queue_t) {
        .ciphertext_stream = bufferstreamCreate(pool, 0),
        .storage           = memoryAllocateZero(sizeof(*queue->storage)),
        .initialized       = true,
    };
    bufferbudgetInit(&queue->budget,
                     (buffer_budget_cost_t) {kTlsRecordShapingQueueHardLimit, kTlsRecordShapingChargeHardLimit});
}

void tlsrecordshapingOutputQueueDestroy(tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL);

    if (! queue->initialized)
    {
        return;
    }

    tunnelCancelFeedback(&queue->wire_ready);
    tls_delay_queue_t_drop(&queue->storage->pending_delays);
    tls_delay_queue_t_drop(&queue->storage->committed_delays);
    sbuf_t *record;
    while ((record = tlsrecordshapingOutputQueuePopReady(queue, 0, true)) != NULL)
    {
        bufferpoolReuseBuffer(queue->ciphertext_stream.pool, record);
    }
    tls_record_queue_t_drop(&queue->storage->records);
    memoryFree(queue->storage);
    bufferbudgetAssertEmpty(&queue->budget);

    bufferstreamDestroy(&queue->ciphertext_stream);
    memoryZero(queue, sizeof(*queue));
}

static bool pushDelay(tls_delay_queue_t *delays, uint32_t delay_ms)
{
    /* Decisions precede the ciphertext budget. Bound STC's signed ring
     * allocation independently, including growth to the next power of two. */
    const size_t max_count = PTRDIFF_MAX / (2U * sizeof(delay_ms));
    if (delay_ms > kTlsRecordShapingMaxDelayMs || (size_t) tls_delay_queue_t_size(delays) >= max_count)
        return false;
    tls_delay_queue_t_push(delays, delay_ms);
    return true;
}

bool tlsrecordshapingOutputQueuePushMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t delay_ms)
{
    assert(queue != NULL && queue->initialized);
    return pushDelay(&queue->storage->committed_delays, delay_ms);
}

bool tlsrecordshapingOutputQueuePushPendingMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t delay_ms)
{
    assert(queue != NULL && queue->initialized);
    return pushDelay(&queue->storage->pending_delays, delay_ms);
}

bool tlsrecordshapingOutputQueueHasPendingMetadata(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);
    return ! tls_delay_queue_t_is_empty(&queue->storage->pending_delays);
}

bool tlsrecordshapingOutputQueueCommitMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t fallback_delay_ms)
{
    assert(queue != NULL && queue->initialized);
    if (fallback_delay_ms > kTlsRecordShapingMaxDelayMs)
        return false;

    tls_delay_queue_t *pending = &queue->storage->pending_delays;
    if (tls_delay_queue_t_is_empty(pending))
        return tlsrecordshapingOutputQueuePushMetadata(queue, fallback_delay_ms);
    if (! tlsrecordshapingOutputQueuePushMetadata(queue, *tls_delay_queue_t_front(pending)))
        return false;
    tls_delay_queue_t_pop(pending);
    return true;
}

static bool parseRecordLength(tlsrecordshaping_output_queue_t *queue, size_t *record_length,
                              char error[kTlsRecordShapingErrorSize])
{
    uint8_t header[kTlsRecordShapingRecordHeaderSize];
    bufferstreamCopyBytesAt(&queue->ciphertext_stream, 0, header, sizeof(header));
    uint16_t body_length = ((uint16_t) header[3] << 8U) | header[4];

    if (header[0] != 0x17 || header[1] != 0x03 || header[2] != 0x03 || body_length == 0 ||
        body_length > kTlsRecordShapingMaxRecordBody)
    {
        return tlsrecordshapingSetError(error,
                                        "outgoing TLS 1.3 record framing mismatch (type=%u version=%02x%02x length=%u)",
                                        (unsigned int) header[0],
                                        (unsigned int) header[1],
                                        (unsigned int) header[2],
                                        (unsigned int) body_length);
    }

    *record_length = kTlsRecordShapingRecordHeaderSize + (size_t) body_length;
    return true;
}

static bool pushOutput(tlsrecordshaping_output_queue_t *queue, sbuf_t *record, uint64_t release_at_ms)
{
    if (! bufferbudgetTryAcquire(&queue->budget, bufferbudgetGetCost(record)))
        return false;

    tls_record_queue_t_push(&queue->storage->records,
                            (tls_shaped_record_t) {.record = record, .release_at_ms = release_at_ms});
    return true;
}

bool tlsrecordshapingOutputQueueFeed(tlsrecordshaping_output_queue_t *queue, sbuf_t *ciphertext, uint64_t now_ms,
                                     char error[kTlsRecordShapingErrorSize])
{
    assert(queue != NULL && queue->initialized && ciphertext != NULL);

    buffer_stream_t *stream = &queue->ciphertext_stream;
    if (sbufGetLength(ciphertext) == 0)
    {
        bufferpoolReuseBuffer(stream->pool, ciphertext);
        return true;
    }
    const size_t available = kTlsRecordShapingQueueHardLimit - bufferbudgetGetUsage(&queue->budget).bytes;
    if (sbufGetLength(ciphertext) > available - bufferstreamGetLength(stream))
    {
        bufferpoolReuseBuffer(stream->pool, ciphertext);
        return tlsrecordshapingSetError(error, "TLS shaping ciphertext byte limit exceeded");
    }
    bufferstreamPush(stream, ciphertext);
    while (bufferstreamGetLength(stream) >= kTlsRecordShapingRecordHeaderSize)
    {
        size_t record_length = 0;
        if (! parseRecordLength(queue, &record_length, error))
        {
            return false;
        }
        if (bufferstreamGetLength(stream) < record_length)
            break;

        tls_delay_queue_t *delays = &queue->storage->committed_delays;
        if (tls_delay_queue_t_is_empty(delays))
            return tlsrecordshapingSetError(error, "outgoing TLS record has no matching shaping decision");

        uint64_t release_at = now_ms + tls_delay_queue_t_pull(delays);
        if (release_at < now_ms)
            release_at = UINT64_MAX;
        const tls_record_queue_t *records = &queue->storage->records;
        if (! tls_record_queue_t_is_empty(records))
            release_at = max(release_at, tls_record_queue_t_back(records)->release_at_ms);

        /* Exact extraction may keep the BIO's entire large buffer for one small
         * record. Compact delayed tails only, leaving immediate output alone. */
        if (release_at > now_ms && bufferstreamGetLength(stream) == record_length &&
            ! bufferstreamSettleRetained(stream, 0))
            return tlsrecordshapingSetError(error, "TLS shaping record cannot fit in a padded buffer");

        sbuf_t *record = bufferstreamReadExact(stream, record_length);
        if (! pushOutput(queue, record, release_at))
        {
            bufferpoolReuseBuffer(stream->pool, record);
            return tlsrecordshapingSetError(error, "TLS shaping record storage limit exceeded");
        }
    }

    /* A split record can retain part of the last BIO buffer between feeds. */
    if (bufferstreamGetLength(stream) != 0 &&
        bufferstreamGetCharge(stream) > kTlsRecordShapingChargeHardLimit - bufferbudgetGetUsage(&queue->budget).charge)
        return tlsrecordshapingSetError(error, "TLS shaping partial record storage limit exceeded");
    return true;
}

bool tlsrecordshapingOutputQueueFinishFeed(const tlsrecordshaping_output_queue_t *queue,
                                           char                                   error[kTlsRecordShapingErrorSize])
{
    assert(queue != NULL && queue->initialized);

    if (bufferstreamGetLength(&queue->ciphertext_stream) != 0)
    {
        return tlsrecordshapingSetError(error, "outgoing TLS write BIO ended with a partial record");
    }
    if (! tls_delay_queue_t_is_empty(&queue->storage->committed_delays))
    {
        return tlsrecordshapingSetError(error, "shaping decision has no matching outgoing TLS record");
    }
    if (tlsrecordshapingOutputQueueHasPendingMetadata(queue))
    {
        return tlsrecordshapingSetError(error, "padding callback decision has no matching outgoing TLS record header");
    }
    return true;
}

static const tls_shaped_record_t *firstRecord(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);
    const tls_record_queue_t *records = &queue->storage->records;
    return tls_record_queue_t_is_empty(records) ? NULL : tls_record_queue_t_front(records);
}

const sbuf_t *tlsrecordshapingOutputQueuePeekReady(const tlsrecordshaping_output_queue_t *queue, uint64_t now_ms)
{
    const tls_shaped_record_t *head = firstRecord(queue);
    return head != NULL && head->release_at_ms <= now_ms ? head->record : NULL;
}

void tlsrecordshapingOutputQueueClearDelays(tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);
    /* A rejected deadline releases only the records already accepted.
     * Preserve pressure and ordinary turn bounds while handing them off. */
    c_foreach(entry, tls_record_queue_t, queue->storage->records) entry.ref->release_at_ms = 0;
}

sbuf_t *tlsrecordshapingOutputQueuePopReady(tlsrecordshaping_output_queue_t *queue, uint64_t now_ms, bool force)
{
    const tls_shaped_record_t *head = firstRecord(queue);
    if (head == NULL || (! force && head->release_at_ms > now_ms))
        return NULL;

    /* Only the deadline can change while the queue owns this buffer. */
    sbuf_t *record = head->record;
    tls_record_queue_t_pop(&queue->storage->records);
    bufferbudgetRelease(&queue->budget, bufferbudgetGetCost(record));
    return record;
}

bool tlsrecordshapingOutputQueueNextDelay(const tlsrecordshaping_output_queue_t *queue, uint64_t now_ms,
                                          uint32_t *delay_ms)
{
    assert(delay_ms != NULL);
    const tls_shaped_record_t *head = firstRecord(queue);
    if (head == NULL)
        return false;

    uint64_t difference = head->release_at_ms <= now_ms ? 0 : head->release_at_ms - now_ms;
    *delay_ms           = difference > UINT32_MAX ? UINT32_MAX : (uint32_t) difference;
    return true;
}

bool tlsrecordshapingOutputQueueShouldPause(const tlsrecordshaping_output_queue_t *queue, bool was_paused)
{
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&queue->budget);
    if (was_paused)
        return used.bytes > kTlsRecordShapingQueueLowWatermark || used.charge > kTlsRecordShapingChargeLowWatermark;
    return used.bytes >= kTlsRecordShapingQueueHighWatermark || used.charge >= kTlsRecordShapingChargeHighWatermark;
}

size_t tlsrecordshapingOutputQueueBytes(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);

    return bufferbudgetGetUsage(&queue->budget).bytes;
}

size_t tlsrecordshapingOutputQueueCount(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);

    return (size_t) tls_record_queue_t_size(&queue->storage->records);
}

bool tlsrecordshapingOutputQueueIsEmpty(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL);

    /* Handshake takeover also queries this queue when record shaping is disabled. */
    if (! queue->initialized)
    {
        return true;
    }

    return tls_record_queue_t_is_empty(&queue->storage->records) &&
           tls_delay_queue_t_is_empty(&queue->storage->committed_delays) &&
           ! tlsrecordshapingOutputQueueHasPendingMetadata(queue) &&
           bufferstreamGetLength(&queue->ciphertext_stream) == 0;
}
