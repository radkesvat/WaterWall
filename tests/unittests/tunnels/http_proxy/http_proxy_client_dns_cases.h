/*
 * Covers: http proxy client dns cases; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Opt-in fixture/header composition. The including suite owns setup, case publication, and
 * cleanup; this header has no independent CTest entry.
 * CTest: Shared header; see the including suite for execution.
 */
static bool fail_child;
tunnel_t   *__real_nodemanagerCreateTunnelInstance(node_t *child_node);
tunnel_t   *__wrap_nodemanagerCreateTunnelInstance(node_t *child_node);
tunnel_t   *__wrap_nodemanagerCreateTunnelInstance(node_t *child_node)
{
    return fail_child ? NULL : __real_nodemanagerCreateTunnelInstance(child_node);
}
/* Included only by the Linux DNS-wrapped fixture. All payload/close callbacks use
 * the exported resolver entry, with both state slots indexed on the same line. */
static LineDnsResolveFn dns_callback;
static tunnel_t        *dns_tunnel;
static void            *dns_userdata;
static unsigned         lookups;
static int              submit_status;
static char             lookup_name[256];
static int              lookup_family;

int __wrap_lineResolveDomainServiceAsync(line_t *l, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata);
int __wrap_lineResolveDomainServiceAsync(line_t *l, const char *domain, const char *service, int socktype,
                                         LineDnsResolveFn callback, tunnel_t *t, void *userdata)
{
    lookup_family = AF_UNSPEC;
    require(l == line && ! service && socktype == SOCK_STREAM, "origin DNS arguments");
    ++lookups;
    stringCopyN(lookup_name, domain, sizeof(lookup_name));
    if (submit_status)
        return submit_status;
    require(! dns_callback, "one origin lookup");
    dns_callback = callback;
    dns_tunnel   = t;
    dns_userdata = userdata;
    lineRef(l);
    return ARES_SUCCESS;
}
int __wrap_lineResolveDomainOnResolverFamilyAsync(line_t *l, dns_resolver_t *resolver, const char *domain,
                                                  const char *service, int socktype, int family,
                                                  LineDnsResolveFn callback, tunnel_t *t, void *userdata);
int __wrap_lineResolveDomainOnResolverFamilyAsync(line_t *l, dns_resolver_t *resolver, const char *domain,
                                                  const char *service, int socktype, int family,
                                                  LineDnsResolveFn callback, tunnel_t *t, void *userdata)
{
    require(resolver == NULL && (family == AF_INET || family == AF_INET6), "origin DNS family arguments");
    int result    = __wrap_lineResolveDomainServiceAsync(l, domain, service, socktype, callback, t, userdata);
    lookup_family = family;
    return result;
}
static void dnsComplete(int status, const dns_resolved_addr_t *answers, size_t count)
{
    require(dns_callback != NULL, "pending DNS");
    LineDnsResolveFn callback = dns_callback;
    dns_callback              = NULL;
    lineDeliverDnsResult(line, dns_tunnel, callback, dns_userdata, status, answers, count);
    lineUnref(line);
    settleClient();
}
static dns_resolved_addr_t answer(const char *ip)
{
    address_context_t ctx = {0};
    require(addresscontextSetIpAddress(&ctx, ip), "DNS answer literal");
    sockaddr_u          sa     = addresscontextToSockAddr(&ctx);
    dns_resolved_addr_t result = {0};
    result.family              = addresscontextIsIpv4(&ctx) ? AF_INET : AF_INET6;
    result.addrlen             = result.family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    memoryCopy(&result.addr, &sa, result.addrlen);
    return result;
}
static const char *dns_policies[] = {"{\"resolve\":false}",
                                     "{\"resolve\":true,\"strategy\":\"accept-dns-returned-order\"}",
                                     "{\"resolve\":true,\"strategy\":\"prefer-ipv4\"}",
                                     "{\"resolve\":true,\"strategy\":\"prefer-ipv6\"}",
                                     "{\"resolve\":true,\"strategy\":\"only-ipv4\"}",
                                     "{\"resolve\":true,\"strategy\":\"only-ipv6\"}",
                                     "{\"resolve\":true,\"strategy\":\"core-settings\"}"};
static void        dnsOpen(unsigned strategy, bool dynamic_address, bool dynamic_port, const char *target)
{
    char json[768];
    stringNPrintf(json,
                  sizeof(json),
                  "{\"target-address\":\"%s\",\"port\":%s,\"dns-behaviour\":%s,\"idle-timeout-ms\":10}",
                  dynamic_address ? "dest_context->address" : target,
                  dynamic_port ? "\"dest_context->port\"" : "443",
                  dns_policies[strategy]);
    defer_start = true;
    lookups     = 0;
    openLine(json);
    defer_start                 = false;
    address_context_t *dest     = lineGetDestinationAddressContext(line);
    const char        *incoming = dynamic_address ? target : "unused.test";
    if (! addresscontextSetIpAddress(dest, incoming))
        addresscontextDomainSetByString(dest, incoming);
    addresscontextSetPort(dest, dynamic_port ? 8443 : 9443);
    addresscontextSetTransportOffer(dest, kAddressContextTransportBoth);
}
static void dnsStart(void)
{
    require(entry == prev->next && (entry == proxy || entry->next == proxy), "exported entry");
    tunnelUpstreamInit(entry, line);
}
static void dnsStartWithUpload(void *userdata)
{
    dnsStart();
    tunnelUpstreamPayload(entry, line, userdata);
}
static void numericWire(const char *authority)
{
    char expected[640];
    stringNPrintf(expected, sizeof(expected), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority);
    require(next_inits == 1 && writes == 1 && ! stringCompare(sent, expected), "numeric CONNECT and Host snapshot");
}
static unsigned drained;
static void     uploadsDrained(tunnel_t *owner, line_t *l)
{
    require(tunnelNotified(owner, l, true, kNotifyDelivery), "unexpected upload notification");
    require(! tunnelReceiverPayloadPending(entry, line, true), "resolver release bypassed a blocked upload");
    ++drained;
}
static void dnsTests(void)
{
    /* The complete strict settings/mode matrix, including construction/destruction. */
    for (unsigned i = 0; i < ARRAY_SIZE(dns_policies); ++i)
        for (unsigned http = 0; http < 2; ++http)
        {
            char json[512];
            stringNPrintf(json,
                          sizeof(json),
                          "{\"mode\":\"%s\",\"target-address\":\"127.0.0.1\",\"port\":443,\"dns-behaviour\":%s}",
                          http ? "http" : "connect",
                          dns_policies[i]);
            tunnel_t *t = config(json);
            require((t != NULL) == (! http || i == 0), "strategy/mode matrix");
            if (t)
                httpproxyclientTunnelDestroy(t, wwLifecycleStartupRollback());
        }
    const char *bad[] = {"null",
                         "1",
                         "true",
                         "{}",
                         "[]",
                         "\"\"",
                         "\"prefer-ipv4\"",
                         "\"RESOLVE-DOMAINS-AND-PREFER-IPV4\"",
                         "\"do-not-resolve-domains\",\"domain-strategy\":\"do-not-resolve-domains\""};
    for (size_t i = 0; i < ARRAY_SIZE(bad); ++i)
    {
        char json[512];
        stringNPrintf(json, sizeof(json), "{\"target-address\":\"x\",\"port\":443,\"domain-strategy\":%s}", bad[i]);
        require(! config(json), "removed domain-strategy accepted");
    }
    const char *bad_policies[] = {"null",
                                  "1",
                                  "true",
                                  "{}",
                                  "[]",
                                  "\"prefer-ipv4\"",
                                  "{\"strategy\":\"prefer-ipv4\"}",
                                  "{\"resolve\":1}",
                                  "{\"resolve\":true,\"strategy\":1}",
                                  "{\"resolve\":true,\"strategy\":\"PREFER-IPV4\"}",
                                  "{\"resolve\":true,\"strategy\":\"resolve-domains-and-prefer-ipv4\"}",
                                  "{\"resolve\":false,\"strategy\":\"prefer-ipv4\"}"};
    for (size_t i = 0; i < ARRAY_SIZE(bad_policies); ++i)
    {
        char json[512];
        stringNPrintf(
            json, sizeof(json), "{\"target-address\":\"x\",\"port\":443,\"dns-behaviour\":%s}", bad_policies[i]);
        require(! config(json), "invalid DNS policy accepted");
    }
    defer_start = true;
    lookups     = 0;
    openLine("{\"target-address\":\"origin.test\",\"port\":443,"
             "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"only-ipv4\"}}");
    defer_start = false;
    dnsStart();
    require(lookups == 1 && ! stringCompare(lookup_name, "origin.test") && ! next_inits,
            "new policy did not resolve prepared CONNECT target");
    dns_resolved_addr_t policy_answer = answer("192.0.2.31");
    dnsComplete(ARES_SUCCESS, &policy_answer, 1);
    numericWire("192.0.2.31:443");
    closeLine();

    fail_child = true;
    require(! config("{\"target-address\":\"x\",\"port\":443,"
                     "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"prefer-ipv4\"}}"),
            "helper construction rollback");
    fail_child                 = false;
    dns_resolved_addr_t both[] = {answer("2001:db8::20"), answer("192.0.2.20")};
    GSTATE.domain_strategy     = kDsOnlyIpV4;
    for (unsigned strategy = 1; strategy < ARRAY_SIZE(dns_policies); ++strategy)
        for (unsigned set = 0; set < 3; ++set)
            for (unsigned mixed = 0; mixed < 4; ++mixed)
            {
                dnsOpen(strategy, mixed & 1, mixed & 2, "origin.test");
                rewrite_target = true;
                dnsStart();
                require(lookup_family == (strategy == 4 || strategy == 6 ? AF_INET
                                          : strategy == 5                ? AF_INET6
                                                                         : AF_UNSPEC),
                        "origin DNS did not query the selected family");
                require(lookups == 1 && ! stringCompare(lookup_name, "origin.test") && ! next_inits && ! writes &&
                            ! lineTunnelIsAttached(line, proxy) && ! twfComponentTimers(getWorkerLoop(0)),
                        "DNS must precede core Init, timer and transport");
                getWorkerLoop(0)->cur_hrtime += UINT64_C(1000000);
                dnsComplete(ARES_SUCCESS, both + (set == 2), set ? 1 : 2);
                bool v4   = strategy == 2 || strategy == 4 || strategy == 6;
                bool fail = (set == 1 && (strategy == 4 || strategy == 6)) || (set == 2 && strategy == 5);
                if (fail)
                    require(! lineIsAlive(line) && ! next_inits && ! finishes && previous_finishes == 1,
                            "no-family closes only source");
                else
                {
                    char expected[64];
                    stringNPrintf(expected,
                                  sizeof(expected),
                                  "%s:%u",
                                  (set == 2 || (! set && v4)) ? "192.0.2.20" : "[2001:db8::20]",
                                  mixed & 2 ? 8443 : 443);
                    numericWire(expected);
                    hpc_lstate_t *ls = lineGetState(line, proxy);
                    require(tunnelWakePending(&ls->timer) && ls->progress_at == hpcNow(line),
                            "DNS consumed idle deadline");
                }
                closeLine();
            }
    for (unsigned family = 0; family < 2; ++family)
    {
        dnsOpen(family ? 4 : 5, false, false, family ? "2001:db8::20" : "192.0.2.20");
        dnsStart();
        require(! lookups, "opposite-family literal was resolved/filtered");
        numericWire(family ? "[2001:db8::20]:443" : "192.0.2.20:443");
        closeLine();
    }
    dnsOpen(2, true, true, "origin.test");
    require(dnsstrategyApplyResolvedAddress(lineGetDestinationAddressContext(line), &both[0]), "resolved input");
    dnsStart();
    require(! lookups, "already resolved dynamic target looked up again");
    numericWire("[2001:db8::20]:8443");
    closeLine();
    dnsOpen(0, false, false, "origin.test");
    dnsStart();
    require(! lookups, "default local lookup");
    numericWire("origin.test:443");
    closeLine();
    for (unsigned invalid = 0; invalid < 8; ++invalid)
    {
        dnsOpen(2, true, true, "origin.test");
        address_context_t *dest = lineGetDestinationAddressContext(line);
        if (invalid == 0)
            dest->port = 0;
        if (invalid == 1)
        {
            addresscontextReset(dest);
            addresscontextSetPort(dest, 443);
            addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        }
        if (invalid == 2)
            addresscontextSetOnlyProtocol(dest, IP_PROTO_UDP);
        if (invalid == 3)
            dest->proto_icmp = true;
        if (invalid == 4)
            dest->proto_packet = true;
        if (invalid == 5)
        {
            addresscontextDomainSetByString(dest, "bad@host");
            addresscontextSetPort(dest, 443);
            addresscontextSetOnlyProtocol(dest, IP_PROTO_TCP);
        }
        if (invalid == 6)
            addresscontextClearProtocols(dest);
        if (invalid == 7)
            addresscontextSetDestinationPinned(dest, true);
        dnsStart();
        require(! lineIsAlive(line) && ! lookups && ! next_inits && ! finishes, "invalid target reached DNS/transport");
        closeLine();
    }
    for (unsigned failure = 0; failure < 7; ++failure)
    {
        dnsOpen(2, false, false, "origin.test");
        submit_status = failure == 0 ? ARES_ECANCELLED : 0;
        dnsStart();
        submit_status = 0;
        if (failure)
        {
            if (failure != 5)
                sendText(false, "retained");
            if (failure == 3 || failure == 5)
                sourceClose();
            if (failure == 6)
                tunnelFailLine(prev, line);
            dnsComplete(failure == 1   ? ARES_ENOTFOUND
                        : failure == 4 ? ARES_ETIMEOUT
                                       : ARES_SUCCESS,
                        both,
                        failure >= 3 ? 2 : 0);
        }
        if (failure == 3)
        {
            require(lineIsAlive(line) && next_inits == 1 && writes == 1 && ! finishes,
                    "source close discarded a retained upload or bypassed CONNECT");
            sendText(true, "HTTP/1.1 200 OK\r\n\r\nbanner");
            require(! lineIsAlive(line) && writes == 2 && strstr(sent, "\r\n\r\nretained") && finishes == 1 &&
                        ! previous_finishes && ! received_length,
                    "DNS did not finish its accepted upload after source close");
        }
        else
        {
            require(! lineIsAlive(line) && ! next_inits && ! writes && ! finishes,
                    "DNS failure/close opened transport");
            require(previous_finishes == (! line->aborting && failure < 5), "source Finish reflected");
        }
        closeLine();
    }
    for (unsigned transport_first = 0; transport_first < 2; ++transport_first)
        for (unsigned rep = 0; rep < 3; ++rep)
        {
            representation = rep;
            dnsOpen(2, false, false, "origin.test");
            sbuf_t   *b        = input("older", 5);
            uintptr_t identity = (uintptr_t) b;
            wloopInvokeNormalCallback(getWorkerLoop(0), dnsStartWithUpload, b);
            require(sourcePaused(), "DNS did not publish its hold");
            sendText(false, "pause");
            drained                  = 0;
            prev->onProtocolProgress = uploadsDrained;
            require(tunnelNotifyDelivery(prev, line, true, false), "older upload drain could not register");
            source_in_est = init_est = init_pause = true;
            dnsComplete(ARES_SUCCESS, both, 2);
            require(sourcePaused() && writes == 1 && established == 2, "startup pressure/Est");
            // Both Est callbacks inject uploads while the resolver is
            // waiting on CONNECT and the transport.
            if (transport_first)
            {
                tunnelReleaseUpstreamInput(next, line);
                require(! drained && sourcePaused() && writes == 1 && tunnelReceiverPayloadPending(entry, line, true),
                        "transport Resume released the pending CONNECT protocol hold");
                sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
            }
            else
            {
                sendText(true, "HTTP/1.1 200 OK\r\n\r\n");
                require(! drained && sourcePaused() && writes == 1 && tunnelReceiverPayloadPending(entry, line, true),
                        "CONNECT acceptance released the pending transport hold");
                tunnelReleaseUpstreamInput(next, line);
            }
            require(! sourcePaused(), "stacked startup left source paused");
            sendText(false, "resume");
            require(! tunnelNotifyPending(prev, line, true, kNotifyDelivery) && drained == 1 && writes == 6 &&
                        strstr(sent, "\r\n\r\nolderpauseearlyearlyresume") && ! sourcePaused() &&
                        ! tunnelPayloadPending(line, true) && tunnelIsTransparentForLine(entry, line) &&
                        (! rep || second_up == identity),
                    "stacked startup blocks lost FIFO, wrapper identity or source release");
            closeLine();
        }
    representation = 0;
    dnsOpen(2, false, false, "origin.test");
    dnsStart();
    buffer_pool_t *pool = lineGetBufferPool(line);
    sbuf_t        *big  = bufferpoolGetBestFit(pool, kLinePayloadLimit, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(big, 1);
    tunnelUpstreamPayload(entry, line, big);
    require(! lineIsAlive(line) && ! next_inits, "resolver overflow");
    dnsComplete(ARES_SUCCESS, both, 2);
    closeLine();
    for (unsigned event = 1; event <= 2; ++event)
    {
        dnsOpen(2, false, false, "origin.test");
        init_est     = event == 1;
        init_pause   = event == 2;
        close_signal = event;
        dnsStart();
        if (event == 2 && sourcePaused())
            sourceClose();
        dnsComplete(ARES_SUCCESS, both, 2);
        require(! lineIsAlive(line) && finishes == (event == 1) && writes == (event == 1),
                "source close during DNS Pause or transport Est reached the wrong initialized side");
        closeLine();
    }
    puts("http_proxy_client_dns: passed");
}

static void dnsShutdown(void)
{
    testCaseSet("worker quiescence before origin DNS completion");
    dnsOpen(2, false, false, "origin.test");
    dnsStart();
    sendText(false, "retained");
    wloop_t *loop = getWorkerLoop(0);
    wloopBeginQuiesce(loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    const dns_resolved_addr_t origin = answer("192.0.2.20");
    dnsComplete(ARES_SUCCESS, &origin, 1);
    require(! lineTunnelIsAttached(line, proxy) && ! next_inits && ! writes && ! twfComponentTimers(loop),
            "late DNS completion started proxy negotiation");
    wloopQuiesceNormalWork(loop);
    tunnelDispatchDrain(getCurrentWorker());
    require(! lineIsAlive(line) && line->aborting, "worker drain left a resolver with held input");
    closeLine();
}
