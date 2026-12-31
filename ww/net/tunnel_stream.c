#include "tunnel_stream.h"

#include "objects/node.h"
#include "splice_buffer.h"

sbuf_t *tunnelStreamBuffer(buffer_pool_t *pool, size_t body, uint16_t padding)
{
    assert(body <= kTunnelPayloadHandoffBytes);
    buffer_pool_fit_t fit;
    if (! bufferpoolQueryBestFit(pool, body, padding, &fit) || fit.allocation_charge > kTunnelStreamHandoffCharge)
        return sbufCreateWithPadding(body, padding);
    return bufferpoolGetBestFit(pool, body, padding);
}

sbuf_t *tunnelStreamEnsureHeadroom(buffer_pool_t *pool, sbuf_t *body, uint16_t header)
{
    const size_t length = sbufGetLength(body);
    assert(length <= kTunnelPayloadHandoffBytes);
    if (tunnelStreamCanFrame(body, header, 0))
        return body;
    if (sbufIsSplice(body))
    {
        body = sbufEnsureHeadroom(pool, body, header);
        if (sbufGetQueueCharge(body) <= kTunnelStreamHandoffCharge)
            return body;
    }
    const uint16_t padding = max(bufferpoolGetLargeBufferPadding(pool), header);
    sbuf_t        *copy    = tunnelStreamBuffer(pool, length, padding);
    sbufReadRangeToMemory(body, sbufAppendSpaceInPlace(copy, length), length);
    bufferpoolReuseBuffer(pool, body);
    return copy;
}

sbuf_t *tunnelPrependStreamHeader(tunnel_t *t, line_t *line, sbuf_t *body, uint16_t header)
{
    assert(header && header <= tunnelGetNode(t)->required_padding_left);
    discard t;
    if (body && ! sbufIsSplice(body) && tunnelStreamCanFrame(body, header, 0))
    {
        sbufShiftLeft(body, header);
        assert(tunnelStreamBufferFits(body));
        return body;
    }

    buffer_pool_t *pool    = lineGetBufferPool(line);
    const size_t   length  = body ? sbufGetLength(body) : 0;
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    sbuf_t        *frame   = length <= (size_t) kTunnelPayloadHandoffBytes - header
                                 ? bufferpoolTryGetBestFit(pool, header + length, padding)
                                 : NULL;
    if (UNLIKELY(! frame))
    {
        if (body)
            lineReuseBuffer(line, body);
        return NULL;
    }
    if (UNLIKELY(sbufGetQueueCharge(frame) > kTunnelStreamHandoffCharge))
    {
        lineReuseBuffer(line, frame);
        frame = sbufCreateWithPadding(header + length, padding);
    }
    uint8_t *wire = sbufAppendSpaceInPlace(frame, header + length);
    if (body)
    {
        sbufReadRangeToMemory(body, wire + header, length);
        lineReuseBuffer(line, body);
    }
    return frame;
}

sbuf_t *tunnelTakeStreamPieceWithHeader(line_t *line, sbuf_t **source, uint16_t header)
{
    sbuf_t      *buf    = *source;
    const size_t length = sbufGetLength(buf);
    const size_t limit  = tunnelStreamBodyLimit(line, buf, header);
    if (tunnelStreamBufferFits(buf) && (! header || length <= limit))
    {
        *source = NULL;
        return buf;
    }

    buffer_pool_t *pool    = lineGetBufferPool(line);
    const uint16_t padding = bufferpoolGetLargeBufferPadding(pool);
    const size_t   take    = min(length, limit);
    sbuf_t        *piece   = tunnelStreamBuffer(pool, take, padding);
    piece                  = sbufMoveRangeTo(pool, buf, piece, take, take, padding);
    assert(tunnelStreamBufferFits(piece));
    if (take == length)
    {
        // Even a small body can occupy an allocation too large to queue.
        bufferpoolReuseBuffer(pool, buf);
        *source = NULL;
    }
    return piece;
}
