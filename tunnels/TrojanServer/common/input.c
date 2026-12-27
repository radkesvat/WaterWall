#include "internal.h"

#include "TrojanCommon/input.h"
#include "loggers/network_logger.h"

void trojanserverResetHeader(trojanserver_lstate_t *ls)
{
    ls->body_length = 0;
    ls->frame_ready = false;
}

bool trojanserverParseInitial(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls)
{
    if (ls->short_password)
    {
        LOGW("TrojanServer: rejected segmented password authentication on worker %u", (unsigned int) lineGetWID(l));
        return trojanserverStartFallback(t, l, ls);
    }
    uint16_t prefix   = (uint16_t) min(bufferreaderLength(&ls->reader), (size_t) kTrojanCommandOffset);
    bool     gathered = bufferreaderGather(&ls->reader, prefix);
    assert(gathered);
    discard gathered;
    /* Short first deliveries already took fallback; cached input stays charged. */
    assert(prefix >= kTrojanPasswordHexLen);
    const uint8_t *separator = ls->header + kTrojanPasswordHexLen;
    if (! memoryEqual(separator, "\r\n", prefix - kTrojanPasswordHexLen))
    {
        if (! ls->credential_accepted)
            return trojanserverStartFallback(t, l, ls);
        tunnelCloseFrom(t, l);
        return false;
    }
    const trojanserver_tstate_t *ts = tunnelGetState(t);
    if (! ls->credential_accepted)
    {
        uint8_t digest[SHA224_DIGEST_SIZE] = {0};
        const bool accepted =
            asciiHexDecodeBytes(ls->header, kTrojanPasswordHexLen, digest, sizeof(digest)) &&
            (ts->no_auth || trojanserverAuthenticateHash(t, l, digest, &ls->user_handle) == kTrojanServerAuthAccepted);
        memoryZero(digest, sizeof(digest));
        if (! accepted)
            return trojanserverStartFallback(t, l, ls);
        ls->credential_accepted = true;
    }
    if (! bufferreaderGather(&ls->reader, kTrojanAddressOffset))
        return true;
    uint8_t command = ls->header[kTrojanCommandOffset];
    if (! ((command == kTrojanCmdConnect && ts->allow_connect) || (command == kTrojanCmdUdpAssociate && ts->allow_udp)))
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    socks_address_t              target;
    const socks_address_result_t parsed =
        trojanGatherAddress(&ls->reader, kTrojanAddressOffset, kTrojanCrlfLen, &target);
    if (parsed == kSocksAddressNeedMore)
        return true;
    const uint16_t header_length = bufferreaderHeaderLength(&ls->reader);
    if (parsed == kSocksAddressInvalid ||
        ! memoryEqual(ls->header + header_length - kTrojanCrlfLen, "\r\n", kTrojanCrlfLen) ||
        (command == kTrojanCmdConnect && target.port == 0))
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    if (! ts->no_auth)
    {
        trojanserverRecordLineUser(l, ls, &ls->user_handle);
    }
    bufferreaderConsumeHeader(&ls->reader);
    if (command == kTrojanCmdUdpAssociate)
    {
        ls->branch = kTrojanServerBranchTrojan;
        ls->phase  = kTrojanServerPhaseUdpWaitPacket;
        trojanserverResetHeader(ls);
        return true;
    }
    trojanserverApplyDestinationContext(l, &target, false);
    trojanserverResetHeader(ls);
    if (bufferreaderLength(&ls->reader) > kTrojanServerMaxPendingBytes ||
        ! bufferreaderMoveToQueue(&ls->reader, &ls->pending_up, false) ||
        ! bufferqueueTryAttachBudget(&ls->pending_up, &ls->output_budget))
    {
        tunnelCloseFrom(t, l);
        return false;
    }
    ls->branch           = kTrojanServerBranchTrojan;
    ls->phase            = kTrojanServerPhaseTcpConnecting;
    ls->next_initialized = true;
    tunnelNextUpstreamInit(t, l);
    if (ls->prev_paused && ! tunnelCanSend(t, l, false))
        ls->prev_paused = false;
    if (ls->prev_paused)
        trojanserverSetPrevPaused(t, l, true);
    return true;
}

static sbuf_t *trojanserverExtractBody(trojanserver_lstate_t *ls)
{
    sbuf_t *result = bufferreaderTakeBody(&ls->reader, ls->body_length);
    trojanserverResetHeader(ls);
    return result;
}

/* False stops the parser after local close. A partial input remains
 * charged and waits for another carrier delivery. */
bool trojanserverDecodeUdp(tunnel_t *t, line_t *l, trojanserver_lstate_t *ls, bool *consumed)
{
    *consumed = false;
    if (! ls->frame_ready)
    {
        const socks_address_result_t parsed = trojanReadUdpHeader(&ls->reader, &ls->body_length);
        if (parsed == kSocksAddressNeedMore)
            return true;
        if (parsed == kSocksAddressInvalid)
        {
            tunnelCloseFrom(t, l);
            return false;
        }
        ls->frame_ready = true;
    }
    if (! bufferreaderBodyReady(&ls->reader, ls->body_length))
    {
        if (bufferreaderSettle(&ls->reader, kTrojanServerMaxInputCharge))
            return true;
        tunnelCloseFrom(t, l);
        return false;
    }
    /* Cache only the wire address until a complete body is available.
     * Each backend owns its immutable address key for the map lifetime. */
    socks_address_t        target;
    socks_address_result_t decoded = socksAddressDecode(ls->header, bufferreaderHeaderLength(&ls->reader), &target);
    assert(decoded == kSocksAddressComplete);
    discard decoded;
    line_t *remote = trojanserverGetOrCreateUdpRemoteLine(t, l, ls, &target);
    sbuf_t *body   = trojanserverExtractBody(ls);
    *consumed      = true;
    if (! remote)
    {
        /* Do not assign a sealed key's datagram to a future replacement. */
        lineReuseBuffer(l, body);
        return true;
    }
    ls->phase    = kTrojanServerPhaseUdpEstablished;
    ++ls->pending_udp;
    trojanserver_lstate_t *destination = lineGetState(remote, t);
    ++destination->pending_udp;
    /* The backend creator observes actual peer admission on its own
     * line. Init and any remembered pressure precede this handoff. */
    tunnelUpstreamPayload(t, remote, body);
    return true;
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
