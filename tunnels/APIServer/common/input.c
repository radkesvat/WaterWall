#include "APIServer/structure.h"
#include "loggers/network_logger.h"

void apiserverReleaseRequest(apiserver_lstate_t *ls)
{
    api_request_t *request = ls->requests;
    assert(request != NULL && ls->input_bytes >= request->wire_size);
    assert(ls->request_wire_bytes >= request->wire_size);
    ls->requests = request->next;
    if (! ls->requests)
        ls->requests_tail = NULL;
    --ls->request_count;
    ls->input_bytes -= request->wire_size;
    ls->request_wire_bytes -= request->wire_size;
    apiserverRelease(ls, request->charge);
    apiserverRequestClear(request);
    memoryFree(request);
}

static void appendRequest(apiserver_lstate_t *ls, api_request_t *r)
{
    if (ls->requests_tail)
        ls->requests_tail->next = r;
    else
        ls->requests = r;
    ls->requests_tail = r;
    ++ls->request_count;
    assert(r->wire_size <= ls->input_bytes - ls->request_wire_bytes);
    ls->request_wire_bytes += r->wire_size;
}

bool apiserverFramingError(apiserver_lstate_t *ls, const char *error)
{
    const apiserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    LOGW("APIServer: rejecting session framing: %s "
         "(header_bytes=%zu, declared_frame_bytes=%zu, received_frame_bytes=%zu, "
         "max_request_envelope=%zu, frame_timeout_ms=%u)",
         error,
         ls->header_size,
         ls->frame_size,
         ls->frame_used,
         ts->limits.max_request_envelope,
         ts->limits.frame_timeout_ms);
    /* The error is only publishable at the head; otherwise closure preserves FIFO. */
    if (ls->requests || ls->output || ! apiserverReserve(ls, sizeof(api_request_t)))
        return false;
    api_request_t *r = memoryAllocateZero(sizeof(*r));
    r->charge        = sizeof(*r);
    r->error         = error;
    r->close         = true;
    r->wire_size     = ls->header_size;
    appendRequest(ls, r);
    ls->header_size    = 0;
    ls->frame_deadline = 0;
    return true;
}

/* Always consume within the first item. The independent gateway charge
 * includes a segment record until the whole allocation has gone away. */
static void consumeInput(apiserver_lstate_t *ls, input_t *input, size_t amount)
{
    const size_t charge = amount == inputLength(input) ? inputAllocationCharge(input) + tunnelInputSegmentSize() : 0;
    streamConsume(inputStream(input), amount);
    if (charge)
    {
        assert(ls->input_charge >= charge);
        ls->input_charge -= charge;
        apiserverRelease(ls, charge);
        if (! ls->frame_used)
        {
            assert(ls->input_fragments != 0);
            --ls->input_fragments;
        }
    }
}

/* Grow only as bytes arrive. A compacted prefix remains in WW. It leaves
 * the raw fragment count as it enters the current frame. Charge both
 * allocations to the gateway domains until WW has retired the old items. */
static bool gatherBody(apiserver_lstate_t *ls, stream_input_t *stream, size_t needed)
{
    size_t capacity = min((size_t) 1024, ls->frame_size);
    while (capacity < needed)
        capacity = capacity > ls->frame_size / 2 ? ls->frame_size : capacity * 2;
    const size_t extra = streamPrefixExtraCharge(stream, needed, capacity);
    if (extra == SIZE_MAX || (extra && ! apiserverReserve(ls, extra)))
        return false;
    ls->input_charge += extra;
    size_t folded;
    if (! streamCompactPrefix(stream, needed, capacity, &folded) || ! streamSettle(stream, SIZE_MAX))
        return false;
    const size_t charge = streamRetainedCost(stream).charge;
    assert(charge <= ls->input_charge);
    if (charge < ls->input_charge)
        apiserverRelease(ls, ls->input_charge - charge);
    ls->input_charge = charge;
    // A preceding gathered segment already left the raw fragment count.
    if (ls->frame_used)
    {
        assert(folded > 0);
        --folded;
    }
    assert(ls->input_fragments >= folded);
    ls->input_fragments -= folded;
    ls->frame_used = needed;
    return true;
}

bool apiserverParseInput(apiserver_lstate_t *ls, input_t *input)
{
    apiserver_tstate_t *ts     = tunnelGetState(ls->tunnel);
    stream_input_t     *stream = inputStream(input);
    size_t              bytes  = 0;
    unsigned            frames = 0;
    while (ls->input_fragments && bytes < kApiTurnBytes && frames < kApiTurnFrames &&
           ls->request_count < ts->limits.max_queued_requests + 1 && ! (ls->requests_tail && ls->requests_tail->close))
    {
        if (ls->header_size == 0)
            ls->frame_deadline = inputTimeMS(input) + ts->limits.frame_timeout_ms;
        if (nodeApiNowMs() >= ls->frame_deadline)
            return apiserverFramingError(ls, "timeout");
        size_t n = kApiTurnBytes - bytes;
        if (ls->header_size < sizeof(ls->header))
        {
            n                     = min(n, min(inputLength(input), sizeof(ls->header) - ls->header_size));
            const uint8_t *header = streamPeek(stream, n);
            if (! header)
                return false;
            memcpy(ls->header + ls->header_size, header, n);
            ls->header_size += n;
            consumeInput(ls, input, n);
            bytes += n;
            if (ls->header_size != sizeof(ls->header))
                continue;
            ls->frame_size = ((uint32_t) ls->header[0] << 24) | ((uint32_t) ls->header[1] << 16) |
                             ((uint32_t) ls->header[2] << 8) | ls->header[3];
            if (! ls->frame_size || ls->frame_size > ts->limits.max_request_envelope)
                return apiserverFramingError(ls, "invalid_request");
            continue;
        }

        // A complete contiguous body can be parsed in place, even when
        // followed by another envelope in the same delivery.
        assert(streamAvailable(stream) > ls->frame_used);
        n = min(n, min(streamAvailable(stream), ls->frame_size) - ls->frame_used);
        bytes += n;
        if (n != ls->frame_size || n > inputLength(input))
        {
            if (! gatherBody(ls, stream, ls->frame_used + n))
                return false;
            if (ls->frame_used < ls->frame_size)
                continue;
        }
        const uint8_t *body = streamPeek(stream, ls->frame_size);
        if (! body)
            return false;
        const size_t owned_charge     = sizeof(api_request_t) + ls->frame_size + 1;
        const size_t temporary_charge = ls->frame_size + 8192;
        if (! apiserverReserve(ls, owned_charge + temporary_charge))
            return false;
        api_request_t *r = memoryAllocateZero(sizeof(*r));
        r->charge        = owned_charge;
        r->wire_size     = ls->frame_size + sizeof(ls->header);
        r->deadline_ms   = nodeApiNowMs() + ts->limits.request_timeout_ms;
        apiserverRequestParse(r, (const char *) body, ls->frame_size);
        apiserverRelease(ls, temporary_charge);
        appendRequest(ls, r);
        consumeInput(ls, input, ls->frame_size);
        ls->frame_size     = 0;
        ls->frame_used     = 0;
        ls->header_size    = 0;
        ls->frame_deadline = 0;
        ++frames;
    }
    return true;
}
