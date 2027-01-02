#pragma once

#include "loggers/network_logger.h"
#include "wwapi.h"

/* Wire limits and the independent all-or-nothing encoder batch. */
enum
{
    kBgpFramePrefix       = 19,
    kBgpMaxApplication    = 65534,
    kBgpMaxWireFrame      = 65553,
    kBgpPendingBytes      = 2 * 1024 * 1024 + kBgpMaxWireFrame,
    kBgpOpenFields        = 10,
    kBgpOpenOptionalMin   = 3,
    kBgpOpenOptionalRange = 8,
    kBgpMaxOpenLength     = kBgpOpenFields + kBgpOpenOptionalMin + kBgpOpenOptionalRange - 1,
    kBgpOutputChargeLimit = 8U * 1024U * 1024U
};

/* Only the client constructs an OPEN. The server validates the peer's OPEN. */
typedef struct bgp_open_identity_s
{
    uint16_t as_number;
    uint32_t router_id;
} bgp_open_identity_t;

typedef struct bgp_stream_s
{
    uint32_t remaining; // Application bytes due after any remaining OPEN options.
    uint8_t  open_optional_remaining;
    bool     client;
    bool     open; // Client OPEN admitted, or server OPEN validated.
} bgp_stream_t;

static inline void bgpCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard reason;
    lineZeroState(lineGetState(l, t), sizeof(bgp_stream_t));
}

static inline void bgpReportFailure(const bgp_stream_t *s, const buffer_queue_t *output, const char *reason)
{
    LOGE("Bgp4%s: closing line: %s "
         "(queued_output_bytes=%zu, output_charge_bytes=%zu, output_byte_limit=%u, output_charge_limit_bytes=%u)",
         s->client ? "Client" : "Server",
         reason,
         bufferqueueGetLength(output),
         bufferqueueGetCharge(output),
         (unsigned) kBgpPendingBytes,
         (unsigned) kBgpOutputChargeLimit);
}

static inline bool bgpHeaderValid(const uint8_t *h, bool first_open)
{
    for (unsigned i = 0; i < 16; ++i)
        if (h[i] != 0xff)
            return false;
    const uint32_t length = ((uint32_t) h[16] << 8) | h[17];
    if (first_open)
        return h[18] == 1 && length > 1 + kBgpOpenFields;
    return h[18] >= 2 && h[18] <= 5 && length > 1;
}

static inline void bgpDecode(tunnel_t *t, line_t *l, bgp_stream_t *s, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    while (streamAvailable(stream) != 0)
    {
        if (s->remaining == 0)
        {
            if (streamAvailable(stream) < kBgpFramePrefix)
                return;
            const uint8_t *header = streamPeek(stream, kBgpFramePrefix);
            if (header == NULL)
                return;
            const bool first_open = ! s->client && ! s->open;
            if (! bgpHeaderValid(header, first_open))
                goto malformed;

            uint32_t bytes = (((uint32_t) header[16] << 8) | header[17]) - 1;
            if (first_open)
            {
                if (streamAvailable(stream) < kBgpFramePrefix + kBgpOpenFields)
                    return;
                header = streamPeek(stream, kBgpFramePrefix + kBgpOpenFields);
                if (header == NULL)
                    return;
                const uint8_t *open = header + kBgpFramePrefix;
                if (open[0] != 4 || bytes <= (uint32_t) kBgpOpenFields + open[9])
                    goto malformed;
                s->open_optional_remaining = open[9];
                bytes -= kBgpOpenFields + open[9];
                s->open = true;
            }
            s->remaining = bytes;
            streamConsume(stream, kBgpFramePrefix + (first_open ? kBgpOpenFields : 0));
        }

        if (s->open_optional_remaining != 0)
        {
            const size_t skip = min((size_t) s->open_optional_remaining, streamAvailable(stream));
            if (skip != 0)
            {
                streamConsume(stream, skip);
                s->open_optional_remaining -= (uint8_t) skip;
            }
        }
        const size_t length = min((size_t) s->remaining, streamAvailable(stream));
        if (length == 0)
            return;
        sbuf_t *body = streamTakeBytes(stream, length);
        if (body == NULL)
            return;
        s->remaining -= (uint32_t) length;
        if (s->client)
            tunnelPrevDownstreamPayload(t, l, body);
        else
            tunnelNextUpstreamPayload(t, l, body);
    }
    return;

malformed:
    LOGE("Bgp4%s: invalid marker, length, type or OPEN fields", s->client ? "Client" : "Server");
    tunnelFailLine(t, l);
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
static inline bool bgpPrepareOutput(const bgp_stream_t *s, buffer_pool_t *pool, buffer_queue_t *output, sbuf_t *input,
                                    const uint8_t *open, uint32_t open_length)
{
    const uint32_t length = sbufGetLength(input);
    const uint32_t first  = kBgpMaxApplication - open_length;
    assert(length > first && bufferqueueGetEntryCount(output) == 0);
    const uint64_t remainder  = length - first;
    const uint64_t frames     = 1 + (remainder + kBgpMaxApplication - 1) / kBgpMaxApplication;
    const uint64_t wire_bytes = (uint64_t) length + frames * kBgpFramePrefix + open_length;
    if (wire_bytes > kBgpPendingBytes)
    {
        char reason[128];
        snprintf(reason, sizeof(reason), "encoded byte limit exceeded (incoming_wire_bytes=%" PRIu64 ")", wire_bytes);
        bufferpoolReuseBuffer(pool, input);
        bgpReportFailure(s, output, reason);
        return false;
    }
    if (! bufferqueueReserveExtra(output, (size_t) frames))
    {
        bufferpoolReuseBuffer(pool, input);
        bgpReportFailure(s, output, "encoded frame queue admission refused");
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
        const size_t charge = bufferqueueGetCharge(output);
        if (charge > kBgpOutputChargeLimit || sbufGetQueueCharge(frame) > kBgpOutputChargeLimit - charge ||
            ! bufferqueueTryPushBack(output, &frame))
        {
            char reason[128];
            snprintf(reason,
                     sizeof(reason),
                     "encoded output storage admission refused (incoming_charge_bytes=%zu)",
                     sbufGetQueueCharge(frame));
            bufferpoolReuseBuffer(pool, frame);
            if (input != NULL)
                bufferpoolReuseBuffer(pool, input);
            bgpReportFailure(s, output, reason);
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

static inline void bgpEncode(tunnel_t *t, line_t *l, bgp_stream_t *s, sbuf_t *input)
{
    if (sbufGetLength(input) == 0)
    {
        lineReuseBuffer(l, input);
        return;
    }
    uint8_t  open[kBgpMaxOpenLength] = {0};
    uint32_t open_length = 0;
    if (s->client && ! s->open)
    {
        const bgp_open_identity_t *identity = tunnelGetConstState(t);
        const uint8_t              optional = (uint8_t) (kBgpOpenOptionalMin + fastRand() % kBgpOpenOptionalRange);
        open_length                         = kBgpOpenFields + optional;
        open[0]                = 4;
        const uint16_t as_wire = htons(identity->as_number), hold = htons(90);
        const uint32_t router_wire = htonl(identity->router_id);
        sbufByteCopy(open + 1, &as_wire, 2);
        sbufByteCopy(open + 3, &hold, 2);
        sbufByteCopy(open + 5, &router_wire, 4);
        open[9] = optional;
        for (uint32_t i = kBgpOpenFields; i < open_length; ++i)
            open[i] = (uint8_t) (fastRand() % 200);
    }
    const uint16_t overhead = (uint16_t) (kBgpFramePrefix + open_length);
    assert(overhead <= t->node->required_padding_left);
    if (sbufGetLength(input) <= kBgpMaxApplication - open_length)
    {
        /* A single frame skips batch admission but still needs a bounded handoff. */
        input = tunnelStreamEnsureHeadroom(lineGetBufferPool(l), input, overhead);
        bgpPrepend(input, open, open_length);
        if (s->client)
            s->open = true;
        bgpSendOutput(t, l, s, input);
        return;
    }
    buffer_queue_t output;
    bufferqueueInitEmpty(&output);
    if (! bgpPrepareOutput(s, lineGetBufferPool(l), &output, input, open, open_length))
    {
        bufferqueueDestroy(&output);
        tunnelFailLine(t, l);
        return;
    }
    if (s->client)
        s->open = true;

    /* Charge the original allocations during batch admission. A short
     * final frame can still need compact storage for the handoff. */
    static_assert((unsigned) kBgpMaxWireFrame <= kTunnelPayloadHandoffBytes, "one BGP frame must fit a handoff");
    while (bufferqueueGetEntryCount(&output) != 0)
        bgpSendOutput(t, l, s, tunnelPopStreamPiece(l, &output));
    bufferqueueDestroy(&output);
}
