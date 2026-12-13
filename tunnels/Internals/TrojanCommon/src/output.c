#include "TrojanCommon/output.h"

bool trojanAddressFromContext(const address_context_t *ctx, socks_address_t *out)
{
    if (! addresscontextHasPort(ctx))
        return false;
    if (addresscontextIsIpv4(ctx))
    {
        out->kind   = kSocksAddressIpv4;
        out->length = 4;
        memoryCopy(out->bytes, &ctx->ip_address.u_addr.ip4.addr, out->length);
    }
    else if (addresscontextIsIpv6(ctx))
    {
        out->kind   = kSocksAddressIpv6;
        out->length = 16;
        memoryCopy(out->bytes, &ctx->ip_address.u_addr.ip6, out->length);
    }
    else if (addresscontextIsDomain(ctx))
    {
        out->kind   = kSocksAddressDomain;
        out->length = ctx->domain_len;
        memoryCopy(out->bytes, ctx->domain, out->length);
    }
    else
        return false;
    out->port     = ctx->port;
    out->consumed = 0;
    return true;
}

void trojanWriteUdpHeader(uint8_t *header, size_t header_len, const socks_address_t *target, uint16_t body_len)
{
    assert(header_len == trojanUdpHeaderLength(target));
    size_t     written = 0;
    const bool encoded = socksAddressEncode(target, header, header_len - kTrojanUdpTrailerLen, &written);
    assert(encoded && written + kTrojanUdpTrailerLen == header_len);
    discard encoded;

    const uint16_t length = htobe16(body_len);
    memoryCopy(header + written, &length, sizeof(length));
    header[written + 2] = '\r';
    header[written + 3] = '\n';
}

bool trojanWrapUdpPayload(buffer_pool_t *pool, sbuf_t **buf_io, const address_context_t *target)
{
    sbuf_t         *buf      = *buf_io;
    const size_t    body_len = sbufGetLength(buf);
    socks_address_t address;
    if (UNLIKELY(body_len > kTrojanMaxUdpBody || ! trojanAddressFromContext(target, &address)))
        return false;

    const size_t header_len = trojanUdpHeaderLength(&address);
    assert(header_len <= kTrojanMaxUdpHeaderLen);
    if (sbufGetHeadroom(buf) < header_len)
        buf = sbufEnsureHeadroom(pool, buf, kTrojanMaxUdpHeaderLen);
    trojanWriteUdpHeader(sbufShiftLeft(buf, header_len), header_len, &address, (uint16_t) body_len);
    *buf_io = buf;
    return true;
}
