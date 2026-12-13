#include "auth.h"
#include "internal.h"

const char *const vmessserverModeNames[kVmessServerModeCount] = {
    [kVmessServerModeAes]    = "aes-128-gcm",
    [kVmessServerModeChaCha] = "chacha20-poly1305",
    [kVmessServerModeNone]   = "none",
    [kVmessServerModeZero]   = "zero",
};

static vmessserver_mode_t requestMode(const vmess_request_header_t *request)
{
    if (request->security == VMESS_SECURITY_AES128_GCM)
        return kVmessServerModeAes;
    if (request->security == VMESS_SECURITY_CHACHA20_POLY1305)
        return kVmessServerModeChaCha;
    assert(request->security == VMESS_SECURITY_NONE);
    return (request->options & VMESS_OPTION_CHUNK) != 0 ? kVmessServerModeNone : kVmessServerModeZero;
}

void vmessserverApplyDestinationContext(line_t *line, const address_context_t *target, bool udp)
{
    addresscontextCopy(lineGetDestinationAddressContext(line), target);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), udp ? IP_PROTO_UDP : IP_PROTO_TCP);
}

static void decodeDestination(const vmess_request_header_t *request, address_context_t *target)
{
    if (request->address_type == kVmessAtypDomain)
    {
        addresscontextDomainSet(target, (const char *) request->address, request->address_length);
        addresscontextSetPort(target, request->port);
        return;
    }
    ip_addr_t address = {0};
    if (request->address_type == kVmessAtypIpv4)
    {
        address.type = IPADDR_TYPE_V4;
        memoryCopy(&address.u_addr.ip4.addr, request->address, 4);
    }
    else
    {
        address.type = IPADDR_TYPE_V6;
        memoryCopy(&address.u_addr.ip6, request->address, 16);
    }
    addresscontextSetIpPort(target, &address, request->port);
}

static bool initializeCrypto(vmessserver_lstate_t *ls)
{
    vmessserver_tstate_t   *ts               = tunnelGetState(ls->tunnel);
    uint8_t                 response_key[16] = {0}, response_iv[16] = {0};
    vmess_request_header_t *request = &ls->request;
    bool                    ok =
        vmessResponseKeys(request->key, request->iv, response_key, response_iv) == kWCryptoOk &&
        vmessResponseHeaderSeal(response_key, response_iv, request->response, ls->response_header) == kWCryptoOk &&
        vmessBodyInit(&ls->input_crypto,
                      request->key,
                      request->iv,
                      request->security,
                      request->options,
                      request->command,
                      false,
                      ts->counter_policy) == kWCryptoOk &&
        vmessBodyInit(&ls->output_crypto,
                      response_key,
                      response_iv,
                      request->security,
                      request->options,
                      request->command,
                      true,
                      ts->counter_policy) == kWCryptoOk;
    if (ok && (request->options & VMESS_OPTION_AUTH_LENGTH) != 0)
    {
        ok = vmessBodySetLengthMaterial(&ls->output_crypto, request->key, request->iv) == kWCryptoOk;
    }
    memorySecureZero(response_key, sizeof(response_key));
    memorySecureZero(response_iv, sizeof(response_iv));
    return ok;
}

static bool startTcpService(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls)
{
    const wid_t           wid        = lineGetWID(line);
    line_t               *service    = lineCreateForTunnel(t, wid);
    vmessserver_lstate_t *service_ls = lineGetState(service, t);
    vmessserver_tstate_t *ts         = tunnelGetState(t);
    vmessserverLinestateInitialize(service_ls, t, service, kVmessServerLineKindTcpService);
    service_ls->client_line          = line;
    service_ls->client_line_ref_held = true;
    service_ls->user_handle          = ls->user_handle;
    service_ls->phase                = kVmessServerPhaseTcpConnecting;
    lineRef(line); /* Association allocation reference; not logical-life permission. */
    lineCopyContext(service, line);
    /* Generic context copying keeps an IP endpoint alone. Preserve its observed
     * ingress name for this same logical request without changing the selected
     * VMess destination or sharing owned domain storage between the two lines. */
    const address_context_t *source = lineGetSourceAddressContext(line);
    if (source->type_ip && source->domain != NULL)
    {
        address_context_t *service_source = lineGetSourceAddressContext(service);
        const bool         copied =
            addresscontextSetObservedDomain(service_source, (const uint8_t *) source->domain, source->domain_len);
        assert(copied);
        discard copied;
        service_source->domain_resolved = source->domain_resolved;
    }
    /* The service continues this authenticated logical request, including a
     * mark used by later routing. It starts with fresh transport/read state. */
    const line_mark_t *mark = lineGetMark(line);
    if (mark != NULL)
        lineSetMark(service, mark);
    ls->tcp_service_line    = service;
    ls->phase               = kVmessServerPhaseTcpConnecting;
    ls->branch_initializing = true;
    service_ls->owned_next  = ts->owned_backends[wid];
    if (service_ls->owned_next != NULL)
        service_ls->owned_next->owned_prev = service_ls;
    ts->owned_backends[wid] = service_ls;

    /* Both roles and the owner inventory precede even an inline Finish at Init. */
    lineRef(line);
    lineRef(service);
    tunnelNextUpStreamInit(t, service);
    bool active = lineIsAlive(line) && ls->tunnel == t && ls->tcp_service_line == service && lineIsAlive(service);
    if (active)
    {
        ls->branch_initializing = false;
        if (ls->response_paused)
        {
            ls->response_paused = false;
            tunnelNextUpStreamPause(t, service);
            active = lineIsAlive(line) && ls->tunnel == t && ls->tcp_service_line == service && lineIsAlive(service);
        }
    }
    lineUnref(service);
    lineUnref(line);
    return active;
}

bool vmessserverHandleInitialRequest(tunnel_t *t, line_t *line, vmessserver_lstate_t *ls)
{
    vmessserver_tstate_t *ts = tunnelGetState(t);
    if (! vmessserverGatherHeader(ls, 16))
        return true;
    switch (ls->auth_result)
    {
    case kVmessServerAuthPending:
        vmessserverAuthSchedule(ls);
        return true;
    case kVmessServerAuthFallbackEligible:
        vmessserverReason(ls, kVmessServerReasonAuthMismatch);
        return vmessserverStartFallback(t, line);
    case kVmessServerAuthMatched:
        break;
    case kVmessServerAuthFailed:
    default:
        goto failed;
    }

    if (! vmessserverGatherHeader(ls, VMESS_REQUEST_PREFIX_SIZE))
        return true;
    if (ls->request_length == 0 &&
        vmessRequestLengthOpen(
            ls->auth_key.cmd_key, ls->header, ls->header + 16, ls->header + 34, &ls->request_length) != kWCryptoOk)
        goto failed;
    if (ls->request_length == 0 || ls->request_length > VMESS_REQUEST_HEADER_MAX)
        goto failed;
    uint16_t total = VMESS_REQUEST_PREFIX_SIZE + ls->request_length + 16;
    if (! vmessserverGatherHeader(ls, total))
        return true;
    if (vmessRequestHeaderOpen(ls->auth_key.cmd_key,
                               ls->header,
                               ls->header + 34,
                               ls->header + VMESS_REQUEST_PREFIX_SIZE,
                               ls->request_length + 16,
                               &ls->request) != kWCryptoOk)
        goto failed;
    if ((ls->request.command == kVmessCmdTcp && ! ts->allow_connect) ||
        (ls->request.command == kVmessCmdUdp && ! ts->allow_udp))
    {
        vmessserverReason(ls, kVmessServerReasonCommandDenied);
        goto failed;
    }
    if ((ts->allowed_security & (1U << requestMode(&ls->request))) == 0)
    {
        vmessserverReason(ls, kVmessServerReasonSecurityDenied);
        goto failed;
    }
    ls->packetaddr = vmessRequestIsPacketAddr(&ls->request);
    if (ls->packetaddr && ! ts->packetaddr)
    {
        vmessserverReason(ls, kVmessServerReasonCommandDenied);
        goto failed;
    }
    if (! initializeCrypto(ls))
        goto failed;
    if (! vmessserverAuthResolve(ls))
    {
        vmessserverReason(ls, kVmessServerReasonAuthUnavailable);
        goto failed;
    }
    if (! vmessReplayAdmit(ts->replay,
                           ls->header,
                           ls->candidate.uuid,
                           ls->request.key,
                           ls->request.iv,
                           ls->auth_timestamp,
                           getTimeOfDayMS() / 1000,
                           getHRTimeUs() / 1000))
    {
        vmessserverReason(ls, kVmessServerReasonReplayOrCapacity);
        goto failed;
    }
    ls->input_bytes -= total;
    ls->header_filled = 0;
    ls->crypto_ready  = true;
    atomicAddU64(&ts->stats.applications, 1);
    vmessserverAuthLineDetach(ls);
    memorySecureZero(ls->auth_key.cmd_key, sizeof(ls->auth_key.cmd_key));
    memorySecureZero(ls->auth_key.auth_key, sizeof(ls->auth_key.auth_key));
    vmessserverRecordLineUser(line, ls);
    if (ls->packetaddr)
    {
        ls->udp_destinations = memoryAllocateZero((size_t) ts->packetaddr_max_destinations * sizeof(line_t *));
        ls->phase            = kVmessServerPhaseUdpConnecting;
        /* The authenticated carrier itself is the local UDP association endpoint.
         * No magic address is ever published to a resolver or connector. */
        ls->transport_est_sent = true;
        if (! lineCallWithRef(line, tunnelPrevDownStreamEst, t))
            return false;
        return ((vmessserver_lstate_t *) lineGetState(line, t))->tunnel == t;
    }
    address_context_t target = {0};
    decodeDestination(&ls->request, &target);
    if (ls->request.command == kVmessCmdUdp)
    {
        bool ok = vmessserverStartUdpBranch(t, line, ls, &target);
        addresscontextReset(&target);
        return ok;
    }
    vmessserverApplyDestinationContext(line, &target, false);
    addresscontextReset(&target);
    return startTcpService(t, line, ls);
failed:
    vmessserverReason(ls, kVmessServerReasonHeader);
    vmessserverCloseLineBidirectional(t, line);
    return false;
}
