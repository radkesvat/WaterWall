#pragma once

#include "loggers/network_logger.h"
#include "tunnel_frame_reader.h"
#include "wwapi.h"

/* The BGP-like wire and retention limits do not depend on pool geometry. */
enum
{
    kBgpFramePrefix       = 19,
    kBgpMaxApplication    = 65534,
    kBgpMaxWireFrame      = 65553,
    kBgpPendingBytes      = 2 * 1024 * 1024 + kBgpMaxWireFrame,
    kBgpReadChargeLimit   = 2 * kBgpPendingBytes,
    kBgpOutputChargeLimit = 8U * 1024U * 1024U
};

typedef struct bgp_stream_s
{
    splice_frame_reader_t input;
    buffer_queue_t        output;
    uint8_t               open_optional_remaining;
    bool                  client : 1;
    bool                  open : 1; // Client OPEN admitted, or server OPEN validated.
} bgp_stream_t;

static inline void bgpStreamInitialize(bgp_stream_t *s, line_t *l, bool client, bool splice_output)
{
    *s = (bgp_stream_t) {.client = client};
    bufferqueueInitEmpty(&s->output);
    spliceframereaderInit(&s->input, lineGetBufferPool(l), kBgpFramePrefix, 0, kBgpReadChargeLimit, splice_output);
}

static inline void bgpStreamDestroy(bgp_stream_t *s)
{
    spliceframereaderDestroy(&s->input);
    bufferqueueDestroy(&s->output);
    lineZeroState(s, sizeof(*s));
}

static inline void bgpCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    bgpStreamDestroy(lineGetState(l, t));
}

static inline void bgpReportFailure(bgp_stream_t *s, const char *reason)
{
    LOGE("Bgp4%s: closing line: %s "
         "(retained_input_bytes=%zu, input_charge_bytes=%zu, input_charge_limit_bytes=%u, "
         "queued_output_bytes=%zu, output_charge_bytes=%zu, output_byte_limit=%u, output_charge_limit_bytes=%u)",
         s->client ? "Client" : "Server",
         reason,
         spliceframereaderLength(&s->input),
         spliceframereaderCharge(&s->input),
         (unsigned) kBgpReadChargeLimit,
         bufferqueueGetLength(&s->output),
         bufferqueueGetCharge(&s->output),
         (unsigned) kBgpPendingBytes,
         (unsigned) kBgpOutputChargeLimit);
}

static inline void bgpClose(tunnel_t *t, line_t *l, bgp_stream_t *s, const char *reason)
{
    bgpReportFailure(s, reason);
    tunnelFailLine(t, l);
}

/* The header cache is borrowed only until extraction mutates the stream. */
static inline bool bgpHeaderValid(const bgp_stream_t *s, const uint8_t *h)
{
    /* The active header was validated before BeginFrame. In particular, the
     * initial OPEN stays cached while its application bytes stream onward. */
    if (spliceframereaderFrameActive(&s->input))
        return true;
    if (h == NULL)
        return true;
    for (unsigned i = 0; i < 16; ++i)
        if (h[i] != 0xff)
            return false;
    const uint32_t length = ((uint32_t) h[16] << 8) | h[17];
    if (length <= 1)
        return false;
    if (! s->client && ! s->open)
        return h[18] == 1 && length > 11;
    return h[18] >= 2 && h[18] <= 5;
}

/* A valid incomplete frame is necessarily smaller than kBgpMaxWireFrame. */
static inline sbuf_t *bgpReadChunk(line_t *l, bgp_stream_t *s, bool *valid)
{
    const uint8_t *h = spliceframereaderPeekHeader(&s->input);
    *valid           = bgpHeaderValid(s, h);
    if (! *valid)
        return NULL;
    if (! spliceframereaderFrameActive(&s->input))
    {
        if (h == NULL)
            return NULL;
        const uint32_t bytes      = (((uint32_t) h[16] << 8) | h[17]) - 1;
        const bool     first_open = ! s->client && ! s->open;
        if (first_open && ! spliceframereaderBodyReady(&s->input, 10))
            return NULL;
        spliceframereaderBeginFrame(&s->input, bytes);
        if (first_open)
        {
            uint8_t open[10];
            sbuf_t *prefix = spliceframereaderTakeChunk(&s->input, sizeof(open));
            sbufReadRangeToMemory(prefix, open, sizeof(open));
            lineReuseBuffer(l, prefix);
            if (open[0] != 4 || spliceframereaderFrameRemaining(&s->input) <= open[9])
            {
                *valid = false;
                return NULL;
            }
            s->open_optional_remaining = open[9];
        }
    }
    if (! s->client && ! s->open)
    {
        const uint32_t skip = min((uint32_t) s->open_optional_remaining, spliceframereaderFrameAvailable(&s->input));
        if (skip != 0)
        {
            spliceframereaderDiscardChunk(&s->input, skip);
            s->open_optional_remaining -= skip;
        }
        if (s->open_optional_remaining != 0)
            return NULL;
        s->open = true;
    }
    const uint32_t bytes = spliceframereaderFrameAvailable(&s->input);
    return bytes == 0 ? NULL : spliceframereaderTakeChunk(&s->input, bytes);
}

static inline void bgpDecode(tunnel_t *t, line_t *l, bgp_stream_t *s, sbuf_t *buf)
{
    if (! tunnelBeginFrameInput(t, l, &s->input, buf, s->client ? "Bgp4Client" : "Bgp4Server"))
        return;
    for (;;)
    {
        bool    valid;
        sbuf_t *body = bgpReadChunk(l, s, &valid);
        if (! valid)
        {
            bgpClose(t, l, s, "invalid marker, length, type or OPEN fields");
            return;
        }
        if (body == NULL)
            break;

        if (s->client)
            tunnelPrevDownstreamPayload(t, l, body);
        else
            tunnelNextUpstreamPayload(t, l, body);
    }
    assert(spliceframereaderLength(&s->input) < kBgpMaxWireFrame);
    if (! spliceframereaderEndDrain(&s->input))
        bgpClose(t, l, s, "incomplete frame storage limit exceeded");
}

static inline void bgpPrepend(sbuf_t *buf, const uint8_t *open, uint32_t open_length)
{
    const uint32_t application = sbufGetLength(buf);
    assert(sbufGetHeadroom(buf) >= kBgpFramePrefix + open_length);
    sbufShiftLeft(buf, kBgpFramePrefix + open_length);
    uint8_t *h = sbufGetMutablePtr(buf);
    memorySet(h, 0xff, 16);
    const uint32_t length = application + open_length + 1;
    assert(length <= UINT16_MAX);
    h[16] = (uint8_t) (length >> 8);
    h[17] = (uint8_t) length;
    h[18] = open_length ? 1 : (uint8_t) (2 + fastRand() % 4);
    if (open_length)
        memoryCopy(h + kBgpFramePrefix, open, open_length);
}

/* Prepare this multi-frame delivery before any handoff. The next
 * delivery waits in the dispatcher until this whole batch has drained. */
static inline bool bgpPrepareOutput(bgp_stream_t *s, sbuf_t *input, const uint8_t *open, uint32_t open_length)
{
    buffer_pool_t *pool   = splicestreamGetPool(s->input.stream);
    const uint32_t length = sbufGetLength(input);
    const uint32_t first  = kBgpMaxApplication - open_length;
    assert(length > first && bufferqueueGetEntryCount(&s->output) == 0);
    const uint64_t remainder  = length - first;
    const uint64_t frames     = 1 + (remainder + kBgpMaxApplication - 1) / kBgpMaxApplication;
    const uint64_t wire_bytes = (uint64_t) length + frames * kBgpFramePrefix + open_length;
    if (wire_bytes > kBgpPendingBytes)
    {
        char reason[128];
        snprintf(reason, sizeof(reason), "encoded byte limit exceeded (incoming_wire_bytes=%" PRIu64 ")", wire_bytes);
        bufferpoolReuseBuffer(pool, input);
        bgpReportFailure(s, reason);
        return false;
    }
    if (! bufferqueueReserveExtra(&s->output, (size_t) frames))
    {
        bufferpoolReuseBuffer(pool, input);
        bgpReportFailure(s, "encoded frame queue admission refused");
        return false;
    }
    /* Reservation and logical-byte admission precede consumption. No callbacks
     * observe this batch until all its independently owned frames are queued. */
    for (uint64_t i = 0; i < frames; ++i)
    {
        const uint32_t count = min(sbufGetLength(input), i == 0 ? first : (uint32_t) kBgpMaxApplication);
        sbuf_t        *frame;
        if (count == sbufGetLength(input) && sbufGetHeadroom(input) >= kBgpFramePrefix + open_length)
        {
            frame = input;
            input = NULL;
        }
        else
        {
            frame = sbufIsSplice(input) ? bufferpoolGetSpliceBuffer(pool) : NULL;
            frame = sbufMoveRangeTo(pool, input, frame, count, count, bufferpoolGetLargeBufferPadding(pool));
        }
        bgpPrepend(frame, open, open_length);
        const size_t charge = bufferqueueGetCharge(&s->output);
        if (charge > kBgpOutputChargeLimit || sbufGetQueueCharge(frame) > kBgpOutputChargeLimit - charge ||
            ! bufferqueueTryPushBack(&s->output, &frame))
        {
            char reason[128];
            snprintf(reason,
                     sizeof(reason),
                     "encoded output storage admission refused (incoming_charge_bytes=%zu)",
                     sbufGetQueueCharge(frame));
            bufferpoolReuseBuffer(pool, frame);
            if (input != NULL)
                bufferpoolReuseBuffer(pool, input);
            bgpReportFailure(s, reason);
            return false;
        }
        open_length = 0;
    }
    if (input != NULL)
        bufferpoolReuseBuffer(pool, input);
    return true;
}

static inline void bgpSendOutput(tunnel_t *t, line_t *l, bgp_stream_t *s, sbuf_t *frame)
{
    if (s->client)
        tunnelNextUpstreamPayload(t, l, frame);
    else
        tunnelPrevDownstreamPayload(t, l, frame);
}

static inline void bgpEncode(tunnel_t *t, line_t *l, bgp_stream_t *s, sbuf_t *input, uint16_t as_number,
                             uint32_t router_id)
{
    if (sbufGetLength(input) == 0)
    {
        lineReuseBuffer(l, input);
        return;
    }
    uint8_t  open[20]    = {0};
    uint32_t open_length = 0;
    if (s->client && ! s->open)
    {
        const uint8_t optional = (uint8_t) (3 + fastRand() % 8);
        open_length            = 10 + optional;
        open[0]                = 4;
        const uint16_t as_wire = htons(as_number), hold = htons(90);
        const uint32_t router_wire = htonl(router_id);
        sbufByteCopy(open + 1, &as_wire, 2);
        sbufByteCopy(open + 3, &hold, 2);
        sbufByteCopy(open + 5, &router_wire, 4);
        open[9] = optional;
        for (uint32_t i = 10; i < open_length; ++i)
            open[i] = (uint8_t) (fastRand() % 200);
    }
    const uint16_t overhead = (uint16_t) (kBgpFramePrefix + open_length);
    assert(overhead <= t->node->required_padding_left);
    if (sbufGetLength(input) <= kBgpMaxApplication - open_length)
    {
        /* The idle direct single frame needs no queued-storage credit. */
        input = sbufEnsureHeadroom(lineGetBufferPool(l), input, overhead);
        bgpPrepend(input, open, open_length);
        if (s->client)
            s->open = true;
        bgpSendOutput(t, l, s, input);
        return;
    }
    if (! bgpPrepareOutput(s, input, open, open_length))
    {
        tunnelFailLine(t, l);
        return;
    }
    if (s->client)
        s->open = true;

    sbuf_t *frame;
    while ((frame = bufferqueuePopFront(&s->output)) != NULL)
        bgpSendOutput(t, l, s, frame);
}
