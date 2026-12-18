#include "structure.h"

#include "loggers/network_logger.h"

static void keepaliveserverSendFrame(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t kind)
{
    const uint32_t length = sbufGetLength(buf);
    assert(length <= kKeepAliveServerMaxPayloadChunkSize);
    assert(t->node->required_padding_left >= kKeepAliveServerFramePrefixSize);
    buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kKeepAliveServerFramePrefixSize);
    /* Only the real left padding is written, including for a private-pipe body. */
    uint8_t *header         = sbufShiftLeft(buf, kKeepAliveServerFramePrefixSize);
    uint32_t network_length = htonl(length + kKeepAliveServerFrameTypeSize);
    sbufByteCopy(header, &network_length, sizeof(network_length));
    header[kKeepAliveServerFrameLengthSize] = kind;
    tunnelPrevDownStreamPayload(t, l, buf);
}

static void keepaliveserverSendControlFrame(tunnel_t *t, line_t *l, uint8_t kind)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufSetLength(buf, 0);
    keepaliveserverSendFrame(t, l, buf, kind);
}

void keepaliveserverSendNormalFrameDownstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (sbufGetLength(buf) > kKeepAliveServerMaxPayloadChunkSize)
    {
        const uint32_t bytes = kKeepAliveServerMaxPayloadChunkSize;
        sbuf_t        *frame = sbufIsSplice(buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
        frame                = sbufMoveRangeTo(pool, buf, frame, bytes, bytes, bufferpoolGetLargeBufferPadding(pool));
        keepaliveserverSendFrame(t, l, frame, kKeepAliveServerFrameKindNormal);
    }
    keepaliveserverSendFrame(t, l, buf, kKeepAliveServerFrameKindNormal);
}

void keepaliveserverConsumeUpstreamFrames(tunnel_t *t, line_t *l)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    for (;;)
    {
        const uint8_t *header = spliceframereaderPeekHeader(&ls->input);
        if (header == NULL)
            break;
        uint32_t network_length;
        sbufByteCopy(&network_length, header, sizeof(network_length));
        const uint32_t body_length = ntohl(network_length);
        const uint8_t  kind        = header[kKeepAliveServerFrameLengthSize];
        if (! spliceframereaderFrameActive(&ls->input))
        {
            if (body_length < kKeepAliveServerFrameTypeSize || body_length > kKeepAliveServerMaxFrameBodyLength)
            {
                LOGW("KeepAliveServer: closing connection: invalid frame body length "
                     "(body_bytes=%u, minimum_bytes=%u, protocol_limit_bytes=%u)",
                     body_length,
                     (unsigned) kKeepAliveServerFrameTypeSize,
                     (unsigned) kKeepAliveServerMaxFrameBodyLength);
                tunnelCloseFrom(t, l, keepaliveserverLinestateDestroy);
                return;
            }
            spliceframereaderBeginFrame(&ls->input, body_length - kKeepAliveServerFrameTypeSize);
        }
        const uint32_t bytes    = spliceframereaderFrameAvailable(&ls->input);
        const bool     finished = bytes == spliceframereaderFrameRemaining(&ls->input);
        if (bytes == 0 && ! finished)
            break;
        if (kind == kKeepAliveServerFrameKindNormal && bytes != 0)
        {
            sbuf_t *body = spliceframereaderTakeChunk(&ls->input, bytes);
            tunnelNextUpStreamPayload(t, l, body);
        }
        else
        {
            spliceframereaderDiscardChunk(&ls->input, bytes);
            if (finished && kind == kKeepAliveServerFrameKindPing)
                keepaliveserverSendControlFrame(t, l, kKeepAliveServerFrameKindPong);
        }
    }
    /* Draining leaves an incomplete validated frame; retained capacity still needs a bound. */
    assert(spliceframereaderLength(&ls->input) < kKeepAliveServerMaxPayloadChunkSize + kKeepAliveServerFramePrefixSize);
    if (! spliceframereaderEndDrain(&ls->input))
    {
        LOGW("KeepAliveServer: closing connection: incomplete frame storage charge exceeded "
             "(retained_charge_bytes=%zu, limit_charge_bytes=%u)",
             spliceframereaderCharge(&ls->input),
             (unsigned) kKeepAliveServerReadChargeLimit);
        tunnelCloseFrom(t, l, keepaliveserverLinestateDestroy);
    }
}
