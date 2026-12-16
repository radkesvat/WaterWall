#include "internal.h"

#include "loggers/network_logger.h"

/* Gather exactly one destination. Partial fields stay in the reader until the next callback. */
static vless_header_result_t readDestination(vlessserver_lstate_t *ls, address_context_t *out)
{
    buffer_reader_t *reader = &ls->reader;
    const uint8_t   *header = ls->header;
    if (! bufferreaderGather(reader, kVlessAddressOffset))
        return kVlessHeaderIncomplete;

    const uint16_t port = ((uint16_t) header[kVlessPortOffset] << 8U) | header[kVlessPortOffset + 1];
    const uint8_t  type = header[kVlessTypeOffset];
    if (type == kVlessAtypDomain)
    {
        if (! bufferreaderGather(reader, kVlessDomainOffset))
            return kVlessHeaderIncomplete;
        const uint8_t length = header[kVlessAddressOffset];
        if (length == 0)
            return kVlessHeaderInvalid;
        if (! bufferreaderGather(reader, kVlessDomainOffset + length))
            return kVlessHeaderIncomplete;
        if (port == 0)
            return kVlessHeaderInvalid;
        addresscontextDomainSet(out, (const char *) header + kVlessDomainOffset, length);
        addresscontextSetPort(out, port);
        return kVlessHeaderReady;
    }

    ip_addr_t ip = {0};
    if (type == kVlessAtypIpv4)
    {
        if (! bufferreaderGather(reader, kVlessIpv4RequestLen))
            return kVlessHeaderIncomplete;
        ip.type = IPADDR_TYPE_V4;
        memoryCopy(&ip.u_addr.ip4.addr, header + kVlessAddressOffset, 4);
    }
    else if (type == kVlessAtypIpv6)
    {
        if (! bufferreaderGather(reader, kVlessIpv6RequestLen))
            return kVlessHeaderIncomplete;
        ip.type = IPADDR_TYPE_V6;
        memoryCopy(&ip.u_addr.ip6, header + kVlessAddressOffset, 16);
    }
    else
        return kVlessHeaderInvalid;

    if (port == 0)
        return kVlessHeaderInvalid;
    addresscontextSetIpPort(out, &ip, port);
    return kVlessHeaderReady;
}

void vlessserverApplyDestinationContext(line_t *l, const address_context_t *target, bool udp)
{
    address_context_t *dest = lineGetDestinationAddressContext(l);

    addresscontextCopy(dest, target);
    addresscontextSetOnlyProtocol(dest, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
}

static bool vlessserverStartTcpBranch(tunnel_t *t, line_t *l, const address_context_t *target)
{
    vlessserverApplyDestinationContext(l, target, false);
    vlessserver_lstate_t *ls = lineGetState(l, t);
    if (! bufferreaderMoveToQueue(&ls->reader, &ls->pending_up, false) ||
        ! bufferqueueTryAttachBudget(&ls->pending_up, &ls->upstream_budget))
    {
        vlessserverCloseLineBidirectional(t, l);
        return false;
    }
    assert(ls->input_dispatching);
    ls->phase                  = kVlessServerPhaseTcp;
    ls->pending_receiver_pause = ls->response_paused;
    if (! lineCallWithRef(l, tunnelNextUpStreamInit, t))
        return false;
    ls = lineGetState(l, t);
    if (ls->tunnel != t)
        return false;
    if (! vlessserverReplayReceiverPause(t, l, ls))
        return false;
    while (ls->tunnel == t && ls->phase != kVlessServerPhaseClosing)
    {
        sbuf_t *out = bufferqueuePopFront(&ls->pending_up);
        if (out == NULL)
            return true;
        if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, out))
            return false;
    }
    return false;
}

bool vlessserverHandleInitialRequest(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    buffer_reader_t      *reader = &ls->reader;
    vlessserver_tstate_t *ts     = tunnelGetState(t);
    /* A complete cached credential prefix has already passed admission. */
    if (bufferreaderHeaderLength(reader) < kVlessCredentialLen)
    {
        /* Only the first callback reaches this point. It must contain the entire credential. */
        if (bufferreaderLength(reader) < kVlessCredentialLen)
        {
            if (atomicLogRateLimiterShouldLog(&ts->segmented_credential_log, 1000))
                LOGW("VlessServer: rejected segmented UUID authentication on worker %u", (unsigned int) lineGetWID(l));
            return vlessserverStartFallback(t, l);
        }
        if (! bufferreaderGather(reader, 1) || ls->header[0] != kVlessVersion ||
            ! bufferreaderGather(reader, kVlessCredentialLen) ||
            (! ts->no_auth && vlessserverAuthenticateUuid(t, l, ls, ls->header + 1) == kVlessServerAuthRejected))
            return vlessserverStartFallback(t, l);
    }

    /* After credential admission, malformed requests close. Incomplete fields wait for more bytes. */
    if (! bufferreaderGather(reader, kVlessCommandOffset))
        return true;
    const uint8_t addons = ls->header[kVlessCredentialLen];
    if (addons != 0)
    {
        if (! bufferreaderGather(reader, kVlessCommandOffset + addons))
            return true;
        goto malformed;
    }
    if (! bufferreaderGather(reader, kVlessPortOffset))
        return true;
    const uint8_t cmd = ls->header[kVlessCommandOffset];
    if (! ((cmd == kVlessCmdTcp && ts->allow_connect) || (cmd == kVlessCmdUdp && ts->allow_udp)))
        goto malformed;

    address_context_t target = {0};
    const vless_header_result_t result = readDestination(ls, &target);
    if (result == kVlessHeaderIncomplete)
        return true;
    if (result == kVlessHeaderInvalid)
        goto malformed;

    bufferreaderConsumeHeader(reader);
    if (! ts->no_auth)
        vlessserverRecordLineUser(l, ls);
    bool ok =
        cmd == kVlessCmdTcp ? vlessserverStartTcpBranch(t, l, &target) : vlessserverStartUdpBranch(t, l, ls, &target);
    addresscontextReset(&target);
    return ok;

malformed:
    vlessserverCloseLineBidirectional(t, l);
    return false;
}
