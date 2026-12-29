#include "TrojanCommon/input.h"

socks_address_result_t trojanGatherAddress(stream_input_t *stream, size_t base, size_t trailer, socks_address_t *target)
{
    const size_t available = streamAvailable(stream);
    if (available < base + 1)
        return kSocksAddressNeedMore;
    const uint8_t *header = streamPeek(stream, base + 1);
    if (! header)
        return kSocksAddressInvalid;
    size_t length;
    switch (header[base])
    {
    case kSocksAddressIpv4:
        length = 7;
        break;
    case kSocksAddressIpv6:
        length = 19;
        break;
    case kSocksAddressDomain:
        if (available < base + 2)
            return kSocksAddressNeedMore;
        header = streamPeek(stream, base + 2);
        if (! header || header[base + 1] == 0)
            return kSocksAddressInvalid;
        length = 4U + header[base + 1];
        break;
    default:
        return kSocksAddressInvalid;
    }
    const size_t end = base + length + trailer;
    if (available < end)
        return kSocksAddressNeedMore;
    header = streamPeek(stream, end);
    if (! header || ! memoryEqual(header + end - kTrojanCrlfLen, "\r\n", kTrojanCrlfLen))
        return kSocksAddressInvalid;
    /* A byte-counted domain must reach DNS and routing unchanged. */
    if (header[base] == kSocksAddressDomain && memchr(header + base + 2, 0, header[base + 1]) != NULL)
        return kSocksAddressInvalid;
    return socksAddressDecode(header + base, length, target);
}

socks_address_result_t trojanPeekUdp(stream_input_t *stream, socks_address_t *target, uint16_t *length, hash_t *hash)
{
    const socks_address_result_t result = trojanGatherAddress(stream, 0, kTrojanUdpTrailerLen, target);
    if (result != kSocksAddressComplete)
        return result;
    if (! target->port)
        return kSocksAddressInvalid;
    const size_t   header_len = target->consumed + kTrojanUdpTrailerLen;
    const uint8_t *header     = streamPeek(stream, header_len);
    if (! header)
        return kSocksAddressInvalid;
    const uint8_t *trailer = header + target->consumed;
    *length                = ((uint16_t) trailer[0] << 8U) | trailer[1];
    if (streamAvailable(stream) < header_len + *length)
        return kSocksAddressNeedMore;
    if (hash)
        *hash = calcHashBytes(header, target->consumed);
    return kSocksAddressComplete;
}

sbuf_t *trojanTakeUdp(line_t *line, stream_input_t *stream, const socks_address_t *target, uint16_t length)
{
    streamConsume(stream, target->consumed + kTrojanUdpTrailerLen);
    if (length)
        return streamTakeBytes(stream, length);
    buffer_pool_t *pool = lineGetBufferPool(line);
    return bufferpoolGetBestFit(pool, 0, bufferpoolGetLargeBufferPadding(pool));
}
