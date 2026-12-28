#include "VlessCommon/protocol.h"

bool vlessPeekUdpPacket(stream_input_t *stream, uint16_t *length)
{
    const size_t available = streamAvailable(stream);
    if (available < kVlessUdpHeaderLen)
        return false;
    const uint8_t *header = streamPeek(stream, kVlessUdpHeaderLen);
    if (! header)
        return false;
    *length = ((uint16_t) header[0] << 8U) | header[1];
    return available >= kVlessUdpHeaderLen + (size_t) *length;
}

sbuf_t *vlessTakeUdpPacket(line_t *line, stream_input_t *stream, uint16_t length)
{
    assert(streamAvailable(stream) >= kVlessUdpHeaderLen + (size_t) length);
    streamConsume(stream, kVlessUdpHeaderLen);
    if (length)
        return streamTakeBytes(stream, length);
    buffer_pool_t *pool = lineGetBufferPool(line);
    return bufferpoolGetBestFit(pool, 0, bufferpoolGetLargeBufferPadding(pool));
}

sbuf_t *vlessPrependUdpHeader(buffer_pool_t *pool, sbuf_t *body)
{
    assert(sbufGetLength(body) <= kVlessMaxUdpBody);
    const uint16_t length = htobe16((uint16_t) sbufGetLength(body));
    body                  = sbufEnsureHeadroom(pool, body, kVlessUdpHeaderLen);
    memoryCopy(sbufShiftLeft(body, kVlessUdpHeaderLen), &length, sizeof(length));
    return body;
}
