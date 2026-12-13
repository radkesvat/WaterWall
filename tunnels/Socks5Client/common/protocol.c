#include "internal.h"

#include "loggers/network_logger.h"

static bool sendBufferUpstream(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    return lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, buf) && socks5clientHasLineState(t, l);
}

bool socks5clientSendGreeting(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    const socks5client_tstate_t *ts       = tunnelGetState(t);
    const uint8_t                methods  = ts->username_len > 0 ? 2 : 1;
    const uint8_t                packet[] = {kSocks5Version, methods, kSocks5NoAuthMethod, kSocks5UserPassMethod};
    const size_t                 length   = 2 + methods;
    sbuf_t                      *buf      = socks5AllocHandshakeBuffer(l, length);
    sbufAppendBytesInPlace(buf, packet, length);

    ls->phase = kSocks5ClientPhaseWaitMethod;
    if (ts->verbose)
        LOGD("Socks5Client: sending method selection with %u method(s)", (unsigned int) methods);
    return sendBufferUpstream(t, l, buf);
}

bool socks5clientSendAuthRequest(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    const socks5client_tstate_t *ts     = tunnelGetState(t);
    const size_t                 length = 3U + ts->username_len + ts->password_len;
    sbuf_t                      *buf    = socks5AllocHandshakeBuffer(l, length);
    uint8_t                     *ptr    = sbufAppendSpaceInPlace(buf, length);

    ptr[0] = kSocks5AuthVersion;
    ptr[1] = ts->username_len;
    memoryCopy(ptr + 2, ts->username, ts->username_len);
    ptr[2 + ts->username_len] = ts->password_len;
    memoryCopy(ptr + 3 + ts->username_len, ts->password, ts->password_len);

    ls->phase = kSocks5ClientPhaseWaitAuth;
    if (ts->verbose)
        LOGD("Socks5Client: sending username/password authentication request");
    return sendBufferUpstream(t, l, buf);
}

bool socks5clientSendCommand(tunnel_t *t, line_t *l, socks5client_lstate_t *ls)
{
    assert(ls->kind == kSocks5ClientLineKindDirect || ls->kind == kSocks5ClientLineKindUdpControl);
    const bool udp = ls->kind == kSocks5ClientLineKindUdpControl;
    // UDP ASSOCIATE requests 0.0.0.0:0. Each datagram carries the final destination.
    socks_address_t target = {.kind = kSocksAddressIpv4, .length = 4};
    if (! udp && ! socks5AddressFromContext(&ls->target_addr, &target))
    {
        LOGE("Socks5Client: unsupported or missing destination address");
        socks5clientCloseLineBidirectional(t, l);
        return false;
    }

    const size_t address_len = socksAddressEncodedLength(&target);
    sbuf_t      *buf         = socks5AllocHandshakeBuffer(l, 3 + address_len);
    uint8_t     *ptr         = sbufAppendSpaceInPlace(buf, 3 + address_len);
    ptr[0]                   = kSocks5Version;
    ptr[1]                   = udp ? kSocks5CommandUdpAssoc : kSocks5CommandConnect;
    ptr[2]                   = 0;
    size_t     written;
    const bool encoded = socksAddressEncode(&target, ptr + 3, address_len, &written);
    assert(encoded && written == address_len);
    discard encoded;

    ls->phase                       = kSocks5ClientPhaseWaitCommand;
    const socks5client_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose)
        LOGD("Socks5Client: sending proxy command %u for target port %u",
             (unsigned int) ptr[1],
             (unsigned int) target.port);
    return sendBufferUpstream(t, l, buf);
}
