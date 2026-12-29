#pragma once

#include "SocksAddress/address_codec.h"
#include "wwapi.h"

enum
{
    kSocks5Version          = 0x05,
    kSocks5NoAuthMethod     = 0x00,
    kSocks5UserPassMethod   = 0x02,
    kSocks5NoAcceptable     = 0xFF,
    kSocks5CommandConnect   = 0x01,
    kSocks5CommandUdpAssoc  = 0x03,
    kSocks5AuthVersion      = 0x01,
    kSocks5MaxControlPrefix = 3 + 2 * UINT8_MAX // RFC 1929 username/password request.
};

static inline sbuf_t *socks5AllocHandshakeBuffer(line_t *l, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    return bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
}

/* The caller peeks up to five bytes to learn the complete command size.
 * The fifth byte itself may still be missing. Zero means an unknown kind. */
static inline size_t socks5CommandLength(const uint8_t *header, size_t available)
{
    assert(available >= 4);
    switch (header[3])
    {
    case kSocksAddressIpv4:
        return 4 + 4 + 2;
    case kSocksAddressIpv6:
        return 4 + 16 + 2;
    case kSocksAddressDomain:
        return available < 5 ? 5 : 5 + header[4] + 2;
    default:
        return 0;
    }
}

/* WaterWall adapters for the independent wire codec. The caller chooses
 * which endpoint to publish and whether it needs local DNS resolution. */
static inline bool socks5AddressFromContext(const address_context_t *ctx, socks_address_t *out)
{
    if (addresscontextIsIpv4(ctx))
    {
        out->kind   = kSocksAddressIpv4;
        out->length = 4;
        memoryCopy(out->bytes, &ctx->ip_address.u_addr.ip4.addr, 4);
    }
    else if (addresscontextIsIpv6(ctx))
    {
        out->kind   = kSocksAddressIpv6;
        out->length = 16;
        memoryCopy(out->bytes, &ctx->ip_address.u_addr.ip6, 16);
    }
    else if (addresscontextIsDomain(ctx))
    {
        out->kind   = kSocksAddressDomain;
        out->length = ctx->domain_len;
        memoryCopy(out->bytes, ctx->domain, ctx->domain_len);
    }
    else
        return false;

    out->port     = ctx->port;
    out->consumed = 0;
    return true;
}

/* The wire codec is byte-counted. Only publish names that DNS and
 * address contexts can represent without truncation. */
static inline bool socks5AddressCanRoute(const socks_address_t *value)
{
    return value->kind != kSocksAddressDomain || memchr(value->bytes, 0, value->length) == NULL;
}

static inline void socks5AddressToContext(const socks_address_t *value, address_context_t *out)
{
    assert(socksAddressEncodedLength(value) != 0 && socks5AddressCanRoute(value));
    if (value->kind == kSocksAddressDomain)
    {
        addresscontextDomainSet(out, (const char *) value->bytes, (uint8_t) value->length);
        out->port = value->port;
    }
    else
    {
        ip_addr_t ip = {0};
        ip.type      = value->kind == kSocksAddressIpv4 ? IPADDR_TYPE_V4 : IPADDR_TYPE_V6;
        if (value->kind == kSocksAddressIpv4)
            memoryCopy(&ip.u_addr.ip4.addr, value->bytes, 4);
        else
            memoryCopy(&ip.u_addr.ip6, value->bytes, 16);
        addresscontextSetIpPort(out, &ip, value->port);
    }
}

typedef enum socks5_datagram_result_e
{
    kSocks5DatagramValid,
    kSocks5DatagramDrop,
    kSocks5DatagramReject
} socks5_datagram_result_t;

/* A fragment, incomplete address or empty domain drops only the datagram.
 * A malformed prefix or unsupported address type closes the affected line. */
static inline socks5_datagram_result_t socks5DecodeDatagram(const uint8_t *wire, size_t length,
                                                            socks_address_t *address)
{
    if (length < 4 || wire[0] != 0 || wire[1] != 0)
        return kSocks5DatagramReject;
    if (wire[2] != 0)
        return kSocks5DatagramDrop;

    const socks_address_result_t parsed = socksAddressDecode(wire + 3, length - 3, address);
    if (parsed == kSocksAddressComplete)
        return kSocks5DatagramValid;
    if (parsed == kSocksAddressNeedMore || (length >= 5 && wire[3] == kSocksAddressDomain && wire[4] == 0))
        return kSocks5DatagramDrop;
    return kSocks5DatagramReject;
}

/* Both UDP directions use RSV, FRAG and the same address field.
 * The caller still owns *buf_io on refusal. */
static inline bool socks5WrapUdpAddress(tunnel_t *t, line_t *l, sbuf_t **buf_io, const socks_address_t *address)
{
    const size_t   address_len = socksAddressEncodedLength(address);
    const uint16_t header_len  = (uint16_t) (3 + address_len);
    if (address_len == 0 || header_len > t->node->required_padding_left)
        return false;
    buffer_pool_t *pool        = lineGetBufferPool(l);
    sbuf_t        *buf         = sbufTryEnsureOrdinary(pool, *buf_io);
    if (buf == NULL)
        return false;
    *buf_io = buf;
    if (sbufGetHeadroom(buf) < header_len)
    {
        buffer_pool_fit_t fit;
        const uint16_t    padding = max(bufferpoolGetLargeBufferPadding(pool), header_len);
        if (! bufferpoolQueryBestFit(pool, sbufGetLength(buf), padding, &fit))
            return false;
        buf     = sbufEnsureHeadroom(pool, buf, header_len);
        *buf_io = buf;
    }

    uint8_t *header = sbufShiftLeft(buf, header_len);
    header[0] = header[1] = header[2] = 0;
    size_t     written;
    const bool encoded = socksAddressEncode(address, header + 3, address_len, &written);
    assert(encoded && written == address_len);
    return encoded;
}

static inline bool socks5WrapUdpPayload(tunnel_t *t, line_t *l, sbuf_t **buf_io, const address_context_t *target)
{
    socks_address_t address;
    return socks5AddressFromContext(target, &address) && socks5WrapUdpAddress(t, l, buf_io, &address);
}
