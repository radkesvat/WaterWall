#include "TlsRecordShapingCommon/record_shaping.h"

struct tlsrecordshaping_metadata_node_s
{
    tlsrecordshaping_metadata_node_t *next;
    uint32_t                          delay_ms;
};

struct tlsrecordshaping_output_node_s
{
    tlsrecordshaping_output_node_t *next;
    sbuf_t                         *record;
    uint64_t                        release_at_ms;
    buffer_budget_cost_t            cost;
};

void tlsrecordshapingOutputQueueInitialize(tlsrecordshaping_output_queue_t *queue, buffer_pool_t *pool)
{
    assert(queue != NULL && pool != NULL);
    *queue = (tlsrecordshaping_output_queue_t) {
        .ciphertext_stream = bufferstreamCreate(pool, 0),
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
    while (queue->metadata_head != NULL)
    {
        tlsrecordshaping_metadata_node_t *next = queue->metadata_head->next;
        memoryFree(queue->metadata_head);
        queue->metadata_head = next;
    }
    while (queue->pending_metadata_head != NULL)
    {
        tlsrecordshaping_metadata_node_t *next = queue->pending_metadata_head->next;
        memoryFree(queue->pending_metadata_head);
        queue->pending_metadata_head = next;
    }
    sbuf_t *record;
    while ((record = tlsrecordshapingOutputQueuePopReady(queue, 0, true)) != NULL)
    {
        bufferpoolReuseBuffer(queue->ciphertext_stream.pool, record);
    }
    bufferbudgetAssertEmpty(&queue->budget);

    bufferstreamDestroy(&queue->ciphertext_stream);
    memoryZero(queue, sizeof(*queue));
}

static void pushMetadata(tlsrecordshaping_metadata_node_t **head, tlsrecordshaping_metadata_node_t **tail,
                         size_t *count, uint32_t delay_ms)
{
    assert(head != NULL && tail != NULL && count != NULL);

    tlsrecordshaping_metadata_node_t *node = memoryAllocateZero(sizeof(*node));
    node->delay_ms                         = delay_ms;
    if (*tail != NULL)
    {
        (*tail)->next = node;
    }
    else
    {
        *head = node;
    }
    *tail = node;
    *count += 1;
}

bool tlsrecordshapingOutputQueuePushMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t delay_ms)
{
    assert(queue != NULL && queue->initialized);

    if (delay_ms > kTlsRecordShapingMaxDelayMs)
    {
        return false;
    }

    pushMetadata(&queue->metadata_head, &queue->metadata_tail, &queue->metadata_count, delay_ms);
    return true;
}

bool tlsrecordshapingOutputQueuePushPendingMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t delay_ms)
{
    assert(queue != NULL && queue->initialized);

    if (delay_ms > kTlsRecordShapingMaxDelayMs)
    {
        return false;
    }

    pushMetadata(
        &queue->pending_metadata_head, &queue->pending_metadata_tail, &queue->pending_metadata_count, delay_ms);
    return true;
}

bool tlsrecordshapingOutputQueueHasPendingMetadata(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL && queue->initialized);

    return queue->pending_metadata_head != NULL;
}

bool tlsrecordshapingOutputQueueCommitMetadata(tlsrecordshaping_output_queue_t *queue, uint32_t fallback_delay_ms)
{
    assert(queue != NULL && queue->initialized);

    if (fallback_delay_ms > kTlsRecordShapingMaxDelayMs)
    {
        return false;
    }

    uint32_t delay_ms = fallback_delay_ms;
    if (queue->pending_metadata_head != NULL)
    {
        tlsrecordshaping_metadata_node_t *node = queue->pending_metadata_head;
        queue->pending_metadata_head           = node->next;
        if (queue->pending_metadata_head == NULL)
        {
            queue->pending_metadata_tail = NULL;
        }
        queue->pending_metadata_count -= 1;
        delay_ms = node->delay_ms;
        memoryFree(node);
    }
    return tlsrecordshapingOutputQueuePushMetadata(queue, delay_ms);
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

static tlsrecordshaping_metadata_node_t *popMetadata(tlsrecordshaping_output_queue_t *queue)
{
    tlsrecordshaping_metadata_node_t *node = queue->metadata_head;
    if (node == NULL)
    {
        return NULL;
    }
    queue->metadata_head = node->next;
    if (queue->metadata_head == NULL)
    {
        queue->metadata_tail = NULL;
    }
    queue->metadata_count -= 1;
    return node;
}

static bool pushOutput(tlsrecordshaping_output_queue_t *queue, sbuf_t *record, uint64_t release_at_ms)
{
    const buffer_budget_cost_t cost = bufferbudgetGetCost(record);
    if (! bufferbudgetTryAcquire(&queue->budget, cost))
        return false;

    tlsrecordshaping_output_node_t *node = memoryAllocateZero(sizeof(*node));
    node->cost                           = cost;
    node->record                         = record;
    node->release_at_ms                  = release_at_ms;
    if (queue->output_tail != NULL)
    {
        queue->output_tail->next = node;
    }
    else
    {
        queue->output_head = node;
    }
    queue->output_tail = node;
    queue->output_count += 1;
    queue->previous_release_at_ms = release_at_ms;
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

        tlsrecordshaping_metadata_node_t *metadata = popMetadata(queue);
        if (metadata == NULL)
        {
            return tlsrecordshapingSetError(error, "outgoing TLS record has no matching shaping decision");
        }

        uint64_t release_at = now_ms + metadata->delay_ms;
        if (release_at < now_ms)
        {
            release_at = UINT64_MAX;
        }
        if (release_at < queue->previous_release_at_ms)
        {
            release_at = queue->previous_release_at_ms;
        }
        memoryFree(metadata);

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
    if (queue->metadata_count != 0)
    {
        return tlsrecordshapingSetError(error, "shaping decision has no matching outgoing TLS record");
    }
    if (queue->pending_metadata_count != 0)
    {
        return tlsrecordshapingSetError(error, "padding callback decision has no matching outgoing TLS record header");
    }
    return true;
}

const sbuf_t *tlsrecordshapingOutputQueuePeekReady(const tlsrecordshaping_output_queue_t *queue, uint64_t now_ms)
{
    assert(queue->initialized);
    const tlsrecordshaping_output_node_t *head = queue->output_head;
    return head != NULL && head->release_at_ms <= now_ms ? head->record : NULL;
}

void tlsrecordshapingOutputQueueClearDelays(tlsrecordshaping_output_queue_t *queue)
{
    /* A rejected deadline releases only the records already accepted.
     * Preserve pressure and ordinary turn bounds while handing them off. */
    for (tlsrecordshaping_output_node_t *node = queue->output_head; node != NULL; node = node->next)
        node->release_at_ms = 0;
    queue->previous_release_at_ms = 0;
}

sbuf_t *tlsrecordshapingOutputQueuePopReady(tlsrecordshaping_output_queue_t *queue, uint64_t now_ms, bool force)
{
    assert(queue != NULL && queue->initialized);

    if (queue->output_head == NULL || (! force && queue->output_head->release_at_ms > now_ms))
    {
        return NULL;
    }

    tlsrecordshaping_output_node_t *node = queue->output_head;
    queue->output_head                   = node->next;
    if (queue->output_head == NULL)
    {
        queue->output_tail            = NULL;
        queue->previous_release_at_ms = 0;
    }
    queue->output_count -= 1;
    bufferbudgetRelease(&queue->budget, node->cost);

    sbuf_t *record = node->record;
    memoryFree(node);
    return record;
}

bool tlsrecordshapingOutputQueueNextDelay(const tlsrecordshaping_output_queue_t *queue, uint64_t now_ms,
                                          uint32_t *delay_ms)
{
    assert(queue != NULL && queue->initialized && delay_ms != NULL);

    if (queue->output_head == NULL)
    {
        return false;
    }
    if (queue->output_head->release_at_ms <= now_ms)
    {
        *delay_ms = 0;
        return true;
    }

    uint64_t difference = queue->output_head->release_at_ms - now_ms;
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

    return queue->output_count;
}

bool tlsrecordshapingOutputQueueIsEmpty(const tlsrecordshaping_output_queue_t *queue)
{
    assert(queue != NULL);

    /* Handshake takeover also queries this queue when record shaping is disabled. */
    if (! queue->initialized)
    {
        return true;
    }

    return queue->output_count == 0 && queue->metadata_count == 0 && queue->pending_metadata_count == 0 &&
           bufferstreamGetLength(&queue->ciphertext_stream) == 0;
}
