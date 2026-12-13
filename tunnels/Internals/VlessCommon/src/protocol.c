#include "VlessCommon/protocol.h"

sbuf_t *vlessTakeUdpPacket(buffer_reader_t *reader)
{
    if (! bufferreaderGather(reader, kVlessUdpHeaderLen))
        return NULL;

    /* An incomplete body leaves its length prefix cached for the next delivery. */
    const uint8_t *header = bufferreaderHeader(reader);
    uint16_t       length = ((uint16_t) header[0] << 8U) | header[1];
    if (! bufferreaderBodyReady(reader, length))
        return NULL;
    return bufferreaderTakeBody(reader, length);
}

sbuf_t *vlessPrependUdpHeader(buffer_pool_t *pool, sbuf_t *body)
{
    assert(sbufGetLength(body) <= kVlessMaxUdpBody);
    const uint16_t length = htobe16((uint16_t) sbufGetLength(body));
    body                  = sbufEnsureHeadroom(pool, body, kVlessUdpHeaderLen);
    memoryCopy(sbufShiftLeft(body, kVlessUdpHeaderLen), &length, sizeof(length));
    return body;
}
