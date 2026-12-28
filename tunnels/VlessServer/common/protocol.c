#include "internal.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

/* Inspect exactly the fields through the destination, leaving any body
 * in its original representation. Consume only a complete valid header. */
static vless_header_result_t readDestination(stream_input_t *stream, address_context_t *out)
{
    const size_t available = streamAvailable(stream);
    if (available < kVlessAddressOffset)
        return kVlessHeaderIncomplete;
    const uint8_t *header = streamPeek(stream, kVlessAddressOffset);
    if (! header)
        return kVlessHeaderInvalid;
    const uint16_t port = ((uint16_t) header[kVlessPortOffset] << 8U) | header[kVlessPortOffset + 1];
    const uint8_t  type = header[kVlessTypeOffset];
    size_t         end;
    switch (type)
    {
    case kVlessAtypDomain:
        if (available < kVlessDomainOffset)
            return kVlessHeaderIncomplete;
        header = streamPeek(stream, kVlessDomainOffset);
        if (! header || ! header[kVlessAddressOffset])
            return kVlessHeaderInvalid;
        end = kVlessDomainOffset + header[kVlessAddressOffset];
        break;
    case kVlessAtypIpv4:
        end = kVlessIpv4RequestLen;
        break;
    case kVlessAtypIpv6:
        end = kVlessIpv6RequestLen;
        break;
    default:
        return kVlessHeaderInvalid;
    }
    if (available < end)
        return kVlessHeaderIncomplete;
    header = streamPeek(stream, end);
    if (! header || ! port)
        return kVlessHeaderInvalid;
    if (type == kVlessAtypDomain)
    {
        const uint8_t length = header[kVlessAddressOffset];
        if (memchr(header + kVlessDomainOffset, 0, length))
            return kVlessHeaderInvalid;
        addresscontextDomainSet(out, (const char *) header + kVlessDomainOffset, length);
        addresscontextSetPort(out, port);
    }
    else
    {
        ip_addr_t ip = {0};
        ip.type      = type == kVlessAtypIpv4 ? IPADDR_TYPE_V4 : IPADDR_TYPE_V6;
        if (type == kVlessAtypIpv4)
            memoryCopy(&ip.u_addr.ip4.addr, header + kVlessAddressOffset, 4);
        else
            memoryCopy(&ip.u_addr.ip6, header + kVlessAddressOffset, 16);
        addresscontextSetIpPort(out, &ip, port);
    }
    streamConsume(stream, end);
    return kVlessHeaderReady;
}

void vlessserverApplyDestinationContext(line_t *l, const address_context_t *target, bool udp)
{
    address_context_t *dest = lineGetDestinationAddressContext(l);

    addresscontextCopy(dest, target);
    addresscontextSetOnlyProtocol(dest, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
}

bool vlessserverHandleInitialRequest(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls, input_t *input)
{
    stream_input_t       *stream = inputStream(input);
    vlessserver_tstate_t *ts     = tunnelGetState(t);
    if (! ls->credential_accepted)
    {
        /* Only the first delivery reaches this point, even when it is empty. */
        if (inputLength(input) < kVlessCredentialLen)
        {
            if (atomicLogRateLimiterShouldLog(&ts->segmented_credential_log, 1000))
                LOGW("VlessServer: rejected segmented UUID authentication on worker %u", (unsigned int) lineGetWID(l));
            return vlessserverStartFallback(t, l);
        }
        const uint8_t *credential = streamPeek(stream, kVlessCredentialLen);
        if (! credential)
            return false;
        if (credential[0] != kVlessVersion ||
            (! ts->no_auth && vlessserverAuthenticateUuid(t, l, ls, credential + 1) == kVlessServerAuthRejected))
            return vlessserverStartFallback(t, l);
        ls->credential_accepted = true;
    }

    /* After credential admission malformed requests never enter fallback. */
    streamDiscardEmpty(stream);
    const size_t available = streamAvailable(stream);
    if (available < kVlessCommandOffset)
        return true;
    const uint8_t *header = streamPeek(stream, min(available, (size_t) kVlessPortOffset));
    if (! header)
        return false;
    const uint8_t addons = header[kVlessCredentialLen];
    if (addons != 0)
    {
        if (available < (size_t) kVlessCommandOffset + addons)
            return true;
        goto malformed;
    }
    if (available < kVlessPortOffset)
        return true;
    const uint8_t cmd = header[kVlessCommandOffset];
    if (! ((cmd == kVlessCmdTcp && ts->allow_connect) || (cmd == kVlessCmdUdp && ts->allow_udp)))
        goto malformed;

    address_context_t           target = {0};
    const vless_header_result_t result = readDestination(stream, &target);
    if (result == kVlessHeaderIncomplete)
        return true;
    if (result == kVlessHeaderInvalid)
        goto malformed;

    if (! ts->no_auth)
        vlessserverRecordLineUser(l, ls);
    if (cmd == kVlessCmdUdp)
    {
        const bool ok = vlessserverStartUdpBranch(t, l, ls, &target);
        addresscontextReset(&target);
        return ok;
    }
    vlessserverApplyDestinationContext(l, &target, false);
    addresscontextReset(&target);
    ls->phase = kVlessServerPhaseTcp;
    tunnelNextUpstreamInit(t, l);
    while (inputHasItem(input))
        inputForward(input);
    return true;

malformed:
    tunnelCloseFrom(t, l);
    return false;
}
