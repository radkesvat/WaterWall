#include "internal.h"

/* Target preparation validates the private destination snapshot before next Init. */
static size_t requestLength(const address_context_t *target)
{
    if (addresscontextIsIpv4(target))
        return kVlessIpv4RequestLen;
    if (addresscontextIsIpv6(target))
        return kVlessIpv6RequestLen;

    assert(addresscontextIsDomain(target));
    return kVlessDomainOffset + target->domain_len;
}

static void writeRequest(uint8_t *header, const vlessclient_tstate_t *ts, const address_context_t *target, bool udp)
{
    assert(addresscontextHasPort(target));
    header[0] = kVlessVersion;
    memoryCopy(header + 1, ts->uuid, sizeof(ts->uuid));
    header[kVlessCredentialLen] = 0; // No request addons.
    header[kVlessCommandOffset] = udp ? kVlessCmdUdp : kVlessCmdTcp;

    const uint16_t port = htobe16(target->port);
    memoryCopy(header + kVlessPortOffset, &port, sizeof(port));
    if (addresscontextIsIpv4(target))
    {
        header[kVlessTypeOffset] = kVlessAtypIpv4;
        memoryCopy(header + kVlessAddressOffset, &target->ip_address.u_addr.ip4.addr, 4);
    }
    else if (addresscontextIsIpv6(target))
    {
        header[kVlessTypeOffset] = kVlessAtypIpv6;
        memoryCopy(header + kVlessAddressOffset, &target->ip_address.u_addr.ip6, 16);
    }
    else
    {
        header[kVlessTypeOffset]    = kVlessAtypDomain;
        header[kVlessAddressOffset] = target->domain_len;
        memoryCopy(header + kVlessDomainOffset, target->domain, target->domain_len);
    }
}

/* Takes ownership of body on every result. The first output is always ordinary. */
bool vlessclientSendInitialRequest(tunnel_t *t, line_t *l, vlessclient_lstate_t *ls, sbuf_t *body)
{
    assert(ls->kind == kVlessClientLineKindDirect || ls->kind == kVlessClientLineKindUdpCarrier);
    const bool     udp         = ls->kind == kVlessClientLineKindUdpCarrier;
    const size_t   body_len    = body == NULL ? 0 : sbufGetLength(body);
    const size_t   request_len = requestLength(&ls->target_addr);
    const size_t   header_len  = request_len + (udp && body != NULL ? kVlessUdpHeaderLen : 0);
    assert(header_len <= kVlessClientInitialPadding && (! udp || body_len <= kVlessMaxUdpBody));

    sbuf_t *buf = tunnelPrependStreamHeader(t, l, body, header_len);
    if (UNLIKELY(! buf))
        return false;
    uint8_t *header = sbufGetMutablePtr(buf);
    writeRequest(header, tunnelGetState(t), &ls->target_addr, udp);
    if (header_len > request_len)
    {
        const uint16_t length = htobe16((uint16_t) body_len);
        memoryCopy(header + request_len, &length, sizeof(length));
    }
    firstPayloadWindowCancel(&ls->first_payload);
    ls->request_sent = true;
    tunnelNextUpstreamPayload(t, l, buf);
    return true;
}
