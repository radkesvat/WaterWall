#include "internal.h"

#include "TrojanCommon/input.h"
#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

bool trojanserverParseInitial(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, input_t *input)
{
    stream_input_t *stream = inputStream(input);
    if (! ls->credential_accepted && inputLength(input) < kTrojanPasswordHexLen)
    {
        LOGW("TrojanServer: rejected segmented password authentication on worker %u", (unsigned int) lineGetWID(l));
        return trojanserverStartFallback(t, l);
    }
    streamDiscardEmpty(stream);
    const size_t   available = streamAvailable(stream);
    const size_t   prefix    = min(available, (size_t) kTrojanCommandOffset);
    const uint8_t *header    = streamPeek(stream, prefix);
    if (! header)
        return false;
    const uint8_t *separator = header + kTrojanPasswordHexLen;
    if (! memoryEqual(separator, "\r\n", prefix - kTrojanPasswordHexLen))
    {
        if (! ls->credential_accepted)
            return trojanserverStartFallback(t, l);
        tunnelCloseFrom(t, l);
        return false;
    }
    const trojanserver_tstate_t *ts = tunnelGetState(t);
    if (! ls->credential_accepted)
    {
        uint8_t digest[SHA224_DIGEST_SIZE] = {0};
        const bool accepted =
            asciiHexDecodeBytes(header, kTrojanPasswordHexLen, digest, sizeof(digest)) &&
            (ts->no_auth || trojanserverAuthenticateHash(t, l, digest, &ls->user_handle) == kTrojanServerAuthAccepted);
        memoryZero(digest, sizeof(digest));
        if (! accepted)
            return trojanserverStartFallback(t, l);
        ls->credential_accepted = true;
    }
    if (available < kTrojanAddressOffset)
        return true;
    header = streamPeek(stream, kTrojanAddressOffset);
    if (! header)
        return false;
    const uint8_t command = header[kTrojanCommandOffset];
    if (! ((command == kTrojanCmdConnect && ts->allow_connect) || (command == kTrojanCmdUdpAssociate && ts->allow_udp)))
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    socks_address_t              target;
    const socks_address_result_t parsed = trojanGatherAddress(stream, kTrojanAddressOffset, kTrojanCrlfLen, &target);
    if (parsed == kSocksAddressNeedMore)
        return true;
    if (parsed == kSocksAddressInvalid || (command == kTrojanCmdConnect && target.port == 0))
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    if (! ts->no_auth)
    {
        trojanserverRecordLineUser(l, ls, &ls->user_handle);
    }
    streamConsume(stream, kTrojanAddressOffset + target.consumed + kTrojanCrlfLen);
    if (command == kTrojanCmdUdpAssociate)
    {
        ls->phase = kTrojanServerPhaseUdpWaitPacket;
        return true;
    }
    trojanserverApplyDestinationContext(l, &target, false);
    ls->phase = kTrojanServerPhaseTcpConnecting;
    tunnelNextUpstreamInit(t, l);
    while (inputHasItem(input))
        inputForward(input);
    tunnelMakeTransparent(t, l);
    return false;
}

void trojanserverApplyDestinationContext(line_t *l, const socks_address_t *target, bool udp)
{
    address_context_t *dest = lineGetDestinationAddressContext(l);
    if (target->kind == kSocksAddressDomain)
    {
        addresscontextDomainSet(dest, (const char *) target->bytes, (uint8_t) target->length);
        addresscontextSetPort(dest, target->port);
    }
    else
    {
        ip_addr_t ip = {0};
        ip.type      = target->kind == kSocksAddressIpv4 ? IPADDR_TYPE_V4 : IPADDR_TYPE_V6;
        if (ip.type == IPADDR_TYPE_V4)
            memoryCopy(&ip.u_addr.ip4.addr, target->bytes, 4);
        else
            memoryCopy(&ip.u_addr.ip6, target->bytes, 16);
        addresscontextSetIpPort(dest, &ip, target->port);
    }
    addresscontextSetOnlyProtocol(dest, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
}
