#include "internal.h"

static sbuf_t *createReply(line_t *l, uint8_t version, uint8_t status)
{
    sbuf_t       *buf     = socks5AllocHandshakeBuffer(l, 2);
    const uint8_t bytes[] = {version, status};
    sbufAppendBytesInPlace(buf, bytes, sizeof(bytes));
    return buf;
}

sbuf_t *socks5serverCreateMethodReply(line_t *l, uint8_t method)
{
    return createReply(l, kSocks5Version, method);
}

sbuf_t *socks5serverCreateAuthReply(line_t *l, uint8_t status)
{
    return createReply(l, kSocks5AuthVersion, status);
}

sbuf_t *socks5serverCreateCommandReply(line_t *l, uint8_t rep, const address_context_t *ctx)
{
    socks_address_t address = {.kind = kSocksAddressIpv4, .length = 4};
    if (ctx != NULL)
    {
        bool converted = socks5AddressFromContext(ctx, &address);
        assert(converted);
        discard converted;
    }
    const size_t addr_len = socksAddressEncodedLength(&address);
    sbuf_t      *buf      = socks5AllocHandshakeBuffer(l, 3 + addr_len);
    uint8_t     *ptr      = sbufAppendSpaceInPlace(buf, 3 + addr_len);
    size_t       written;
    bool         encoded = socksAddressEncode(&address, ptr + 3, addr_len, &written);
    assert(encoded);
    discard encoded;
    ptr[0] = kSocks5Version;
    ptr[1] = rep;
    ptr[2] = 0;
    return buf;
}

socks_address_result_t socks5serverParseAddressBytes(const uint8_t *buf, size_t len, address_context_t *out,
                                                     size_t *consumed)
{
    socks_address_t              value;
    const socks_address_result_t result = socksAddressDecode(buf, len, &value);
    if (result != kSocksAddressComplete)
        return result;
    if (! socks5AddressCanRoute(&value))
        return kSocksAddressInvalid;
    socks5AddressToContext(&value, out);
    *consumed = value.consumed;
    return kSocksAddressComplete;
}
