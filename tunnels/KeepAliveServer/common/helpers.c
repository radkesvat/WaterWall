#include "structure.h"

#include "loggers/network_logger.h"

static void keepaliveserverSendFrame(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t kind)
{
    const uint32_t length = sbufGetLength(buf);
    assert(length <= kKeepAliveMaxPayloadChunkSize);
    assert(t->node->required_padding_left >= kKeepAliveFramePrefixSize);
    buf = sbufEnsureHeadroom(lineGetBufferPool(l), buf, kKeepAliveFramePrefixSize);
    /* Only the real left padding is written, including for a private-pipe body. */
    uint8_t *header         = sbufShiftLeft(buf, kKeepAliveFramePrefixSize);
    uint32_t network_length = htonl(length + kKeepAliveFrameTypeSize);
    sbufByteCopy(header, &network_length, sizeof(network_length));
    header[kKeepAliveFrameLengthSize] = kind;
    tunnelPrevDownstreamPayload(t, l, buf);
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
    while (sbufGetLength(buf) > kKeepAliveMaxPayloadChunkSize)
    {
        const uint32_t bytes = kKeepAliveMaxPayloadChunkSize;
        sbuf_t        *frame = sbufIsSplice(buf) ? bufferpoolGetSpliceBuffer(pool) : NULL;
        frame                = sbufMoveRangeTo(pool, buf, frame, bytes, bytes, bufferpoolGetLargeBufferPadding(pool));
        keepaliveserverSendFrame(t, l, frame, kKeepAliveFrameKindNormal);
    }
    keepaliveserverSendFrame(t, l, buf, kKeepAliveFrameKindNormal);
}

void keepaliveserverConsumeUpstreamFrames(tunnel_t *t, line_t *l, input_t *input)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    stream_input_t           *stream = inputStream(input);
    streamDiscardEmpty(stream);
    sbuf_t *body;
    uint8_t kind;
    while ((kind = keepaliveRead(t, l, &ls->reader, stream, &body)) != 0)
    {
        if (kind == kKeepAliveFrameKindNormal)
            tunnelNextUpstreamPayload(t, l, body);
        else if (kind == kKeepAliveFrameKindPing)
            keepaliveserverSendControlFrame(t, l, kKeepAliveFrameKindPong);
    }
}
