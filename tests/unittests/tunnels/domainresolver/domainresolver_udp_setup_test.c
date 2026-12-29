/* The source owns each normal UDP line. The selected connector and its private
 * resolver borrow it. Record the datagram handoff before kernel I/O. */
#include "domainresolver_udp_setup_fixture.h"

#include "DomainResolver/structure.h"
#include "TcpUdpConnector/interface.h"
#include "UdpConnector/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/udp_local_socket.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "worker_messages.h"

static unsigned writes;
static uint16_t ports[8];
static uint32_t addresses[8];
static char     bytes[8];
static size_t   lengths[8];
static int      families[8];
static unsigned draws;
static bool     control_draws;
static unsigned established;

static twf_worker_env_t env;
static node_t           source_node, connector_node;
static tunnel_chain_t  *chain;
static tunnel_t        *connector;
static line_t          *batch_target;
static unsigned         source_finishes;

static const char udp_settings[] =
    "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\",\"port\":\"src_context->port\","
    "\"dns-behaviour\":{\"resolve\":true,\"mode\":\"native\",\"strategy\":\"accept-dns-returned-order\"}}";

uint64_t __real_fastRand64(void);
uint64_t __wrap_fastRand64(void);
uint64_t __wrap_fastRand64(void)
{
    if (! control_draws)
        return __real_fastRand64();
    return draws++;
}

int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer, const sockaddr_u *local);
int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer, const sockaddr_u *local)
{
    const size_t length = sbufGetLength(buf);
    twfRequire(local == NULL && writes < ARRAY_SIZE(ports) && length <= 1, "unexpected UDP output");
    families[writes] = peer->sa.sa_family;
    ports[writes]    = ntohs(peer->sa.sa_family == AF_INET ? peer->sin.sin_port : peer->sin6.sin6_port);
    if (peer->sa.sa_family == AF_INET)
        addresses[writes] = peer->sin.sin_addr.s_addr;
    else
    {
        twfRequire(peer->sa.sa_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&peer->sin6.sin6_addr),
                   "unexpected IPv6 DNS selection");
        addresses[writes] = 0;
    }
    lengths[writes] = length;
    bytes[writes++] = length ? (char) sbufGetRawPtr(buf)[0] : 0;
    bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
    return (int) length;
}

static void observeEst(tunnel_t *source, line_t *line)
{
    discard source;
    discard line;
    ++established;
}

static void sourceFinish(tunnel_t *source, line_t *line)
{
    twfRequire(! lineCanStartWork(line, source), "source remained open during Finish");
    ++source_finishes;
}

static tunnel_t *openFixture(bool combined, void (*on_est)(tunnel_t *, line_t *), const char *settings)
{
    twfWorkerEnvSetup(&env, 8192, 0);
    GSTATE.domain_strategy = kDsPreferIpV4;
    resetLookups();
    writes = established = draws = source_finishes = 0;
    control_draws                                  = false;
    source_node                                    = (node_t) {.type                  = (char *) "udp-source",
                                                               .name                  = (char *) "udp-source",
                                                               .next                  = (char *) "out",
                                                               .flags                 = kNodeFlagChainHead,
                                                               .layer_group           = kNodeLayer4,
                                                               .layer_group_prev_node = kNodeLayerNone,
                                                               .layer_group_next_node = kNodeLayer4Datagram,
                                                               .can_have_next         = true};
    connector_node                                 = combined ? nodeTcpUdpConnectorGet() : nodeUdpConnectorGet();
    connector_node.name                            = (char *) "out";
    connector_node.node_settings_json              = cJSON_Parse(settings);
    twfRequire(connector_node.node_settings_json != NULL, "invalid connector configuration");
    udpLocalBufferSettings(connector_node.node_settings_json);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t *source = tunnelCreate(&source_node, 0, 0);
    connector        = nodemanagerCreateTunnelInstance(&connector_node);
    twfRequire(source != NULL && connector != NULL, "connector fixture construction failed");
    source->fnEstD          = on_est;
    source->fnFinishD       = sourceFinish;
    source_node.instance    = source;
    connector_node.instance = connector;
    source_node.hash_name   = calcHashBytes(source_node.name, stringLength(source_node.name));
    source_node.hash_next   = connector_node.hash_name =
        calcHashBytes(connector_node.name, stringLength(connector_node.name));
    tunnel_t       *roots[] = {source, connector};
    tunnel_chain_t *chains[ARRAY_SIZE(roots)];
    size_t          count = 0;
    twfRequire(topologyBuild(roots, ARRAY_SIZE(roots), 1, chains, &count) && count == 1,
               "UDP connector graph assembly failed");
    chain = chains[0];
    twfRequire(tunnelchainFinalize(chain), "UDP connector graph validation failed");
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(chain->finalized && wwStartupSucceeded(result), "fixture chain startup failed");
    return source;
}

static line_t *createLine(tunnel_t *source)
{
    line_t *line = lineCreateForTunnel(source, 0);
    lineRef(line); // Observe logical death and reclamation independently.
    return line;
}

static void releaseLine(tunnel_t *source, line_t *line)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(source, line);
    twfRequire(! lineIsAlive(line) && lineRunnableEventCount(line) == 0, "UDP line still owns work after close");
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        twfRequireLineStateZeroed(line, chain->tunnels.tuns[i], "UDP close retained a participant's state");
    twfRequireOwnedLineReclaimed(line, "UDP source");
}

static void quiesceTunnels(void)
{
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->onWorkerQuiesce(chain->tunnels.tuns[i], 0, wwLifecycleProcessShutdown());
}

static void closeFixture(tunnel_t *source, line_t *line)
{
    control_draws = false;
    releaseLine(source, line);
    twfRequireEqualU32(masterpoolGetCheckedOut(chain->masterpool_line_pool), 0, "UDP source retained a line");
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    if (! wloopIsQuiescing(env.loop))
        quiesceTunnels();
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->onWorkerStop(chain->tunnels.tuns[i], 0, context);
    connector->onDestroy(connector, context);
    tunnelDestroy(source);
    tunnelchainDestroy(chain);
    cJSON_Delete(connector_node.node_settings_json);
    memoryFree(connector_node.type);
    twfWorkerEnvTeardown(&env);
}

static void setEndpoints(line_t *line, const char *ip, uint16_t port)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, ip, 53, IP_PROTO_UDP), "bad test address");
    address_context_t *source = lineGetSourceAddressContext(line);
    twfRequire(addresscontextSetIpAddressPortProtocol(source, "127.0.0.1", port, IP_PROTO_UDP), "bad source address");
    twfRequire(addresscontextSetObservedDomain(source, (const uint8_t *) "source.test", 11), "bad observed domain");
}

static void sendByte(tunnel_t *source, line_t *line, char value)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, value != 0);
    sbufGetMutablePtr(buf)[0] = (uint8_t) value;
    tunnelNextUpstreamPayload(source, line, buf);
}

static void setName(line_t *line, const char *name)
{
    address_context_t *destination = lineGetDestinationAddressContext(line);
    addresscontextDomainSetByString(destination, name);
    addresscontextSetPort(destination, 53);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
}

static void pump(void)
{
    for (unsigned i = 0; i < 8; ++i)
        discard wloopProcessEvents(env.loop, 0);
}

static void sendStartupBatch(tunnel_t *source, line_t *trigger)
{
    /* A second line's Est can trigger this same batch on an idle companion. */
    if (batch_target == NULL)
        return;
    line_t *line = batch_target;
    twfRequire(lineCanStartWork(line, source), "UDP batch lost its source");
    sendByte(source, line, 'B');
    sendByte(source, line, 'C');
    twfRequire(writes == 0 && lineRunnableEventCount(line) == 2,
               trigger == line ? "UDP reversal interrupted Est" : "companion UDP batch interrupted Est");
}

typedef enum
{
    kEstReversal,
    kIdleCompanion,
    kResolvingCompanion
} batch_case_t;

static void testStartupBatch(bool combined, batch_case_t mode)
{
    twfSetCase(mode == kEstReversal     ? "UDP reversal from Est keeps the logical peer"
               : mode == kIdleCompanion ? "companion Est sends to a distinct UDP peer"
                                        : "UDP datagrams survive the worker queue and the resolver backlog");
    tunnel_t *source = openFixture(combined, sendStartupBatch, udp_settings);
    line_t   *line   = createLine(source);
    setEndpoints(line, "127.0.0.1", 20001);
    batch_target = mode == kEstReversal ? line : NULL;
    if (mode == kResolvingCompanion)
        setName(line, "initial.test");
    tunnelNextUpstreamInit(source, line);
    if (mode != kEstReversal)
    {
        line_t *trigger = createLine(source);
        setEndpoints(trigger, "127.0.0.4", 20004);
        batch_target = line;
        tunnelNextUpstreamInit(source, trigger);
        batch_target = NULL;
        if (mode == kResolvingCompanion)
        {
            expectLookup(line, "initial.test");
            twfRequire(! writes && tunnelConsumerPaused(source, line, true) &&
                           ! tunnelConsumerPaused(source, trigger, true),
                       "DNS pressure escaped the resolving line");
            settleLookup(line, ARES_SUCCESS, 0x7f000001U);
            pump();
        }
        sendByte(source, trigger, 'D');
        twfRequire(writes == 3 && bytes[2] == 'D' && addresses[2] == htonl(0x7f000004U) && ports[2] == 20004,
                   "companion lost its independent endpoint");
        releaseLine(source, trigger);
    }
    batch_target = NULL;
    twfRequire(lineCanStartWork(line, source) && writes == (mode == kEstReversal ? 2U : 3U),
               "UDP batch did not drain after Est");
    sendByte(source, line, 'A');
    twfRequire(bytes[0] == 'B' && bytes[1] == 'C' && bytes[writes - 1] == 'A', "UDP datagrams lost FIFO order");
    twfRequire(addresses[0] == htonl(0x7f000001U) && ports[0] == 20001 && addresses[1] == addresses[0] &&
                   ports[1] == ports[0] && addresses[writes - 1] == addresses[0] && ports[writes - 1] == ports[0],
               "UDP replay lost the selected destination or source port");
    expectLookupCount(mode == kResolvingCompanion);
    closeFixture(source, line);
    twfRequire(! source_finishes, "source close reflected Finish");
}

static void sendAtChargeLimit(tunnel_t *source, line_t *line, bool overflow)
{
    const size_t limit    = kDomainResolverMaxPendingBytes;
    const size_t capacity = limit - sizeof(sbuf_t) - kSbufAllocationAlignment;
    sbuf_t      *buf      = bufferpoolGetBestFit(lineGetBufferPool(line), capacity + overflow, 0);
    twfRequire(overflow ? sbufGetQueueCharge(buf) > limit : sbufGetQueueCharge(buf) == limit,
               "missed the UDP startup FIFO charge boundary");
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 'B';
    tunnelNextUpstreamPayload(source, line, buf);
}

static void testFixedEndpoint(bool cancel)
{
    twfSetCase(cancel ? "source close cancels prepared UDP endpoint before delayed Init"
                      : "fixed UDP endpoint survives delayed Init and a parked writer");
    const char settings[] = "{\"address\":\"initial.test\",\"port\":20001,"
                            "\"dns-behaviour\":{\"resolve\":true,\"mode\":\"native\","
                            "\"strategy\":\"accept-dns-returned-order\"}}";
    tunnel_t  *source     = openFixture(false, observeEst, settings);
    line_t    *line       = createLine(source);
    setEndpoints(line, "127.0.0.8", 20008);
    setName(line, "logical.test");
    tunnelNextUpstreamInit(source, line);
    expectLookup(line, "initial.test");
    sendAtChargeLimit(source, line, false);
    domainresolver_lstate_t *ls = lineGetState(line, source->next);
    twfRequire(lineCanStartWork(line, source) && bufferqueueGetEntryCount(&ls->pending) == 1 &&
                   bufferbudgetGetUsage(&ls->pending_budget).charge == kDomainResolverMaxPendingBytes,
               "UDP FIFO charged data beyond the retained buffer");
    settleLookup(line, ARES_SUCCESS, 0x7f000001U);
    twfRequire(! lineTunnelIsAttached(line, connector) && ! writes && ! established,
               "connector Init ran in the DNS callback");
    if (cancel)
    {
        tunnelCloseFrom(source, line);
        pump();
        twfRequire(! lineIsAlive(line) && ! writes && ! established, "canceled DNS answer escaped to a closed line");
    }
    else
    {
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(! writes && established == 1 && ls->replay != NULL && ls->pending_source_hold &&
                       bufferqueueGetEntryCount(&ls->pending) == 1,
                   "connector Est did not leave the datagram with the resolver until feedback settled");
        tunnelHoldUpstreamInput(connector, line);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(! writes && ls->pending_source_hold && bufferqueueGetEntryCount(&ls->pending) == 1 &&
                       tunnelRetryPending(source->next, line, true) && ! ls->replay &&
                       ! tunnelPayloadPending(line, true),
                   "resolver did not park a single writer at the held receiver");
        tunnelReleaseUpstreamInput(connector, line);
        pump();
        twfRequire(writes == 1 && bytes[0] == 'B' && addresses[0] == htonl(0x7f000001U) && ports[0] == 20001 &&
                       tunnelIsTransparentForLine(source->next, line),
                   "delayed connector lost the prepared endpoint or parked input");
        const address_context_t *logical = lineGetDestinationAddressContext(line);
        twfRequire(addresscontextIsDomain(logical) && strcmp(logical->domain, "logical.test") == 0 &&
                       ! logical->domain_resolved && logical->port == 53,
                   "physical selection changed the logical destination");
        sendByte(source, line, 'C');
        twfRequire(writes == 2 && bytes[1] == 'C' && addresses[1] == addresses[0] && ports[1] == ports[0],
                   "later datagram lost the fixed peer");
    }
    expectLookupCount(1);
    closeFixture(source, line);
}

static void testPendingClose(bool over_limit)
{
    twfSetCase(over_limit ? "resolver refuses a datagram over its charge limit"
                          : "source Finish discards a held datagram before DNS");
    tunnel_t *source = openFixture(false, observeEst, udp_settings);
    line_t   *line   = createLine(source);
    setEndpoints(line, "127.0.0.1", 20001);
    setName(line, "initial.test");
    tunnelNextUpstreamInit(source, line);
    expectLookup(line, "initial.test");
    twfRequire(! tunnelConsumerPaused(source, line, true), "resolver paused before the first datagram");
    if (over_limit)
        sendAtChargeLimit(source, line, true);
    else
    {
        sendByte(source, line, 0);
        domainresolver_lstate_t *ls = lineGetState(line, source->next);
        twfRequire(tunnelConsumerPaused(source, line, true) && ls->pending_source_hold &&
                       bufferqueueGetEntryCount(&ls->pending) == 1 && ! bufferqueueGetLength(&ls->pending),
                   "resolver failed to retain an empty datagram before holding its source");
        tunnelCloseFrom(source, line);
    }
    twfRequire(! lineIsAlive(line) && ! writes && source_finishes == (over_limit ? 1U : 0U),
               "pending datagram close lost or reflected Finish");
    settleLookup(line, ARES_SUCCESS, 0x7f000001U);
    pump();
    twfRequire(! writes && ! established, "late DNS completion reopened a closed line");
    closeFixture(source, line);
}

static void testCandidateList(bool combined)
{
    twfSetCase("packet mode waits for every answer and draws over the surviving weights on each send");
    const char settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                            "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":3},"
                            "{\"address\":\"failed.test\",\"port\":20002,\"weight\":5},"
                            "{\"address\":\"last.test\",\"port\":20003,\"weight\":1}],"
                            "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"accept-dns-returned-order\"}}";
    tunnel_t  *source     = openFixture(combined, observeEst, settings);
    line_t    *line       = createLine(source);
    setName(line, "logical.test");
    control_draws = true;
    tunnelNextUpstreamInit(source, line);
    expectLookup(line, "failed.test");
    sendByte(source, line, 'A');
    sendByte(source, line, 0);
    settleLookup(line, ARES_ETIMEOUT, 0);
    pump();
    expectLookup(line, "last.test");
    sendByte(source, line, 'B');
    twfRequire(! writes && ! established && ! draws && tunnelConsumerPaused(source, line, true),
               "partial setup admitted traffic, reported Est or chose a peer");
    settleLookup(line, ARES_SUCCESS, 0x7f000003U);
    pump();
    twfRequire(established == 1 && writes == 3 && ! tunnelConsumerPaused(source, line, true),
               "complete list failed to establish and drain");
    sendByte(source, line, 'C');
    sendByte(source, line, 'D');
    twfRequire(writes == 5 && draws == 5 && lengths[1] == 0 && ! memcmp(bytes, "A\0BCD", 5),
               "packet selection changed FIFO order or the empty datagram");
    for (unsigned i = 0; i < writes; ++i)
        twfRequire(ports[i] == (i == 3 ? 20003 : 20001) && addresses[i] == htonl(i == 3 ? 0x7f000003U : 0x7f000001U),
                   "failed target remained in the cumulative draw range");
    expectLookupCount(2);
    closeFixture(source, line);
}

static void testConnectionSelection(void)
{
    twfSetCase("connection mode resolves the selected name only, once for the life of the line");
    const char settings[] = "{\"addresses\":["
                            "{\"address\":\"selected.test\",\"port\":20001,\"weight\":1},"
                            "{\"address\":\"unselected.test\",\"port\":20002,\"weight\":1}]}";
    tunnel_t  *source     = openFixture(false, observeEst, settings);
    line_t    *line       = createLine(source);
    setName(line, "logical.test");
    control_draws = true;
    tunnelNextUpstreamInit(source, line);
    expectLookup(line, "selected.test");
    sendByte(source, line, 'A');
    settleLookup(line, ARES_SUCCESS, 0x7f000001U);
    pump();
    sendByte(source, line, 'B');
    twfRequire(draws == 1 && writes == 2 && established == 1 && ports[0] == 20001 && ports[1] == ports[0] &&
                   addresses[0] == htonl(0x7f000001U) && addresses[1] == addresses[0],
               "connection mode changed the selected physical peer");
    expectLookupCount(1);
    closeFixture(source, line);
}

static void testMixedAnswers(void)
{
    twfSetCase("prefer-ipv6 chooses the second DNS answer alongside a numeric IPv4 target");
    const char settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                            "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":1},"
                            "{\"address\":\"mixed.test\",\"port\":20002,\"weight\":1}],"
                            "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"prefer-ipv6\"}}";
    tunnel_t  *source     = openFixture(false, observeEst, settings);
    line_t    *line       = createLine(source);
    setName(line, "logical.test");
    control_draws = true;
    tunnelNextUpstreamInit(source, line);
    expectLookup(line, "mixed.test");
    sendByte(source, line, 'A');
    settleLookup(line, ARES_SUCCESS, 0x7f000002U);
    pump();
    sendByte(source, line, 'B');
    twfRequire(draws == 2 && writes == 2 && established == 1 && ports[0] == 20001 && ports[1] == 20002 &&
                   families[0] == AF_INET && families[1] == AF_INET6,
               "one address family or the configured answer preference was lost");
    expectLookupCount(1);
    closeFixture(source, line);
}

static void testQuiesce(bool awaiting_answer)
{
    twfSetCase(awaiting_answer ? "quiesce during UDP lookup" : "quiesce before deferred UDP setup resumes");
    const char settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                            "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":1},"
                            "{\"address\":\"last.test\",\"port\":20002,\"weight\":1}]}";
    tunnel_t  *source     = openFixture(false, observeEst, settings);
    line_t    *line       = createLine(source);
    setName(line, "logical.test");
    tunnelNextUpstreamInit(source, line);
    sendByte(source, line, 'A');
    expectLookup(line, "last.test");
    if (! awaiting_answer)
        settleLookup(line, ARES_SUCCESS, 0x7f000002U);
    wloopBeginQuiesce(env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    quiesceTunnels();
    if (awaiting_answer)
        settleLookup(line, ARES_ECANCELLED, 0);
    wloopQuiesceNormalWork(env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    expectLookupCount(1);
    twfRequire(! writes && ! established, "quiescence published a partial UDP setup");
    closeFixture(source, line);
}

static void testCacheHits(void)
{
    twfSetCase("immediate answers advance one query per turn and preserve duplicate peers and their ports");
    const char settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                            "{\"address\":\"cached.test\",\"port\":20001,\"weight\":1},"
                            "{\"address\":\"cached2.test\",\"port\":20002,\"weight\":1},"
                            "{\"address\":\"127.0.0.2\",\"port\":20002,\"weight\":1}],"
                            "\"dns-behaviour\":{\"resolve\":true,\"strategy\":\"accept-dns-returned-order\"}}";
    tunnel_t  *source     = openFixture(false, observeEst, settings);
    line_t    *line       = createLine(source);
    // A cache hit during Init must leave the active frame before delivery.
    mutexInit(&env.worker.control_mutex);
    workerMessagesInit(&env.worker);
    twfRequire(workerMessagesOpenAdmission(&env.worker), "DNS result queue did not open");
    setName(line, "logical.test");
    control_draws = true;
    tunnelNextUpstreamInit(source, line);
    expectLookupCount(1);
    sendByte(source, line, 'A');
    twfRequire(! writes && ! established, "immediate completion reentered Init");
    pump();
    sendByte(source, line, 'B');
    sendByte(source, line, 'C');
    twfRequire(writes == 3 && draws == 3 && ports[0] == 20001 && ports[1] == 20002 && ports[2] == 20002 &&
                   addresses[0] == htonl(0x7f000002U) && addresses[1] == addresses[0] && addresses[2] == addresses[0],
               "duplicate peer selection lost a weight or port");
    expectLookupCount(2);
    workerMessagesDestroy(&env.worker);
    mutexDestroy(&env.worker.control_mutex);
    env.worker.loop = env.loop;
    closeFixture(source, line);
}

static void testResolvedBatch(void)
{
    twfSetCase("already resolved UDP targets yield before publishing the last candidate");
    // The setup cursor yields after 64 entries, even without a DNS callback.
    char   settings[8192] = "{\"balance-mode\":\"packet\",\"addresses\":[";
    size_t used           = strlen(settings);
    for (unsigned i = 0; i < 65; ++i)
    {
        int n = snprintf(settings + used,
                         sizeof(settings) - used,
                         "{\"address\":\"dest_context->address\",\"port\":%u,\"weight\":1}%s",
                         20000U + i,
                         i == 64 ? "]}" : ",");
        twfRequire(n > 0 && (size_t) n < sizeof(settings) - used, "UDP setup list truncated");
        used += (size_t) n;
    }

    tunnel_t *source = openFixture(false, observeEst, settings);
    line_t   *line   = createLine(source);
    setName(line, "resolved.test");
    address_context_t *logical = lineGetDestinationAddressContext(line);
    twfRequire(ipaddr_aton("127.0.0.3", &logical->ip_address), "invalid resolved address");
    logical->domain_resolved = true;
    control_draws            = true;
    draws                    = 64;
    tunnelNextUpstreamInit(source, line);
    sendByte(source, line, 'A');
    twfRequire(! established && ! writes && draws == 64 && tunnelConsumerPaused(source, line, true),
               "the numeric prefix escaped before the entire list was ready");
    pump();
    expectLookupCount(0);
    twfRequire(established == 1 && writes == 1 && draws == 65 && bytes[0] == 'A' && ports[0] == 20064 &&
                   addresses[0] == htonl(0x7f000003U) && logical->port == 53 &&
                   addresscontextIsDomainResolved(logical) && strcmp(logical->domain, "resolved.test") == 0 &&
                   tunnelIsTransparentForLine(source->next, line),
               "resuming target preparation missed the last entry or changed the logical endpoint");
    closeFixture(source, line);
}

static void testSetupFailure(void)
{
    const char *settings[] = {"{\"balance-mode\":\"packet\",\"addresses\":["
                              "{\"address\":\"failed.test\",\"port\":20001,\"weight\":1},"
                              "{\"address\":\"last.test\",\"port\":20002,\"weight\":1}]}",
                              "{\"balance-mode\":\"packet\",\"addresses\":["
                              "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":1},"
                              "{\"address\":\"refused.test\",\"port\":20002,\"weight\":1}]}",
                              "{\"address\":\"127.0.0.1\",\"port\":20001}"};
    for (unsigned i = 0; i < ARRAY_SIZE(settings); ++i)
    {
        twfSetCase(i == 0   ? "all candidate lookups failed"
                   : i == 1 ? "refused DNS submission cancels the entire list"
                            : "failed pinned relay cannot fall back to the configured endpoint");
        tunnel_t *source = openFixture(false, observeEst, settings[i]);
        line_t   *line   = createLine(source);
        setName(line, "pinned.test");
        addresscontextSetDestinationPinned(lineGetDestinationAddressContext(line), i == 2);
        tunnelNextUpstreamInit(source, line);
        if (i != 1)
        {
            expectLookup(line, i == 0 ? "failed.test" : "pinned.test");
            sendByte(source, line, 'A');
            settleLookup(line, ARES_ENOTFOUND, 0);
            pump();
            if (i == 0)
            {
                expectLookup(line, "last.test");
                settleLookup(line, ARES_ETIMEOUT, 0);
                pump();
            }
        }
        twfRequire(! lineIsAlive(line) && ! writes && ! established && source_finishes == 1,
                   "failed setup opened or retained a connector");
        expectLookupCount(i == 0 ? 2 : 1);
        closeFixture(source, line);
    }
}

static void testDisabledAndPinned(void)
{
    const char settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                            "{\"address\":\"unresolved.test\",\"port\":20001,\"weight\":5},"
                            "{\"address\":\"127.0.0.2\",\"port\":\"random(20002,20010)\",\"weight\":1}],"
                            "\"dns-behaviour\":{\"resolve\":false}}";
    for (unsigned pinned = 0; pinned < 2; ++pinned)
    {
        twfSetCase(pinned ? "numeric pin bypasses configured targets and preserves DNS origin"
                          : "disabled resolution keeps only numeric peers and chooses random port once");
        tunnel_t *source = openFixture(false, observeEst, settings);
        line_t   *line   = createLine(source);
        setEndpoints(line, "127.0.0.1", 20001);
        address_context_t *logical = lineGetDestinationAddressContext(line);
        addresscontextSetResolverDns(logical, pinned);
        addresscontextSetDestinationPinned(logical, pinned);
        control_draws = true;
        tunnelNextUpstreamInit(source, line);
        sendByte(source, line, 'A');
        sendByte(source, line, 'B');
        twfRequire(writes == 2 && established == 1 && ports[0] == ports[1] && addresses[0] == addresses[1] &&
                       addresses[0] == htonl(pinned ? 0x7f000001U : 0x7f000002U) &&
                       (pinned ? ports[0] == 53 : (ports[0] >= 20002 && ports[0] <= 20010)) &&
                       ! addresscontextDestinationIsPinned(logical) && addresscontextIsResolverDns(logical) == pinned &&
                       draws == ! pinned,
                   "numeric selection redrew a port, ignored a pin or switched to a failed target");
        expectLookupCount(0);
        closeFixture(source, line);
    }
}

int main(int argc, char **argv)
{
    controlled_udp_sockets = argc == 2 && stringCompare(argv[1], "--local-udp") == 0;
    twfRequire(argc == 1 || controlled_udp_sockets, "unexpected UDP setup test argument");
    for (unsigned combined = 0; combined < 2; ++combined)
    {
        testStartupBatch(combined, kEstReversal);
        testStartupBatch(combined, kIdleCompanion);
        testStartupBatch(combined, kResolvingCompanion);
        testCandidateList(combined);
    }
    testPendingClose(false);
    testPendingClose(true);
    testFixedEndpoint(true);
    testFixedEndpoint(false);
    testConnectionSelection();
    if (controlled_udp_sockets)
        testMixedAnswers();
    testQuiesce(true);
    testQuiesce(false);
    testCacheHits();
    testResolvedBatch();
    testSetupFailure();
    testDisabledAndPinned();
    return 0;
}
