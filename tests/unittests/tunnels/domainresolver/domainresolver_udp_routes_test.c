/* The source owns each normal UDP line. The selected connector and its private
 * resolver borrow it. Record the datagram handoff before kernel I/O. */
#include "domainresolver_udp_routes_fixture.h"

#include "DomainResolver/structure.h"
#include "TcpUdpConnector/interface.h"
#include "UdpConnector/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/protocols/udp_local_socket.h"
#include "net/tunnel_flow_advanced.h"

unsigned route_write_count;
wio_t   *route_output;
uint16_t route_ports[8];
uint32_t route_addresses[8];
char     route_bytes[8];

static twf_worker_env_t env;
static node_t           source_node, connector_node;
static tunnel_chain_t  *chain;
static tunnel_t        *connector;
static line_t          *batch_target;
static unsigned         source_finishes;

static const char udp_settings[] =
    "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\",\"port\":\"src_context->port\","
    "\"dns-behaviour\":{\"resolve\":true,\"mode\":\"native\",\"strategy\":\"accept-dns-returned-order\"}}";

int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer, const sockaddr_u *local);
int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer, const sockaddr_u *local)
{
    twfRequire(local == NULL && route_write_count < ARRAY_SIZE(route_ports) && peer->sa.sa_family == AF_INET &&
                   sbufGetLength(buf) == 1,
               "unexpected UDP output");
    route_output                       = io;
    route_ports[route_write_count]     = ntohs(peer->sin.sin_port);
    route_addresses[route_write_count] = peer->sin.sin_addr.s_addr;
    route_bytes[route_write_count++]   = (char) sbufGetRawPtr(buf)[0];
    bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
    return 1;
}

static void closeOnPause(tunnel_t *source, line_t *line)
{
    const domainresolver_lstate_t *ls = lineGetState(line, source->next);
    twfRequire(ls->phase == kDomainResolverPhaseResolving && ls->pending_source_hold &&
                   bufferqueueGetEntryCount(&ls->pending) == 1 && domainresolver_route_queue_t_size(&ls->routes) == 1,
               "resolver paused before retaining the datagram and its route");
    const domainresolver_datagram_route_t *saved = domainresolver_route_queue_t_front(&ls->routes);
    twfRequire(saved->source.type_ip && saved->source.domain != NULL &&
                   strcmp(saved->source.domain, "source.test") == 0 &&
                   saved->source.domain != lineGetSourceAddressContext(line)->domain,
               "resolver lost or borrowed a source observation while DNS was pending");
    tunnelCloseFrom(source, line);
}

static void ignoreSignal(tunnel_t *source, line_t *line)
{
    discard source;
    discard line;
}

static void sourceFinish(tunnel_t *source, line_t *line)
{
    twfRequire(! lineCanStartWork(line, source), "source remained open during Finish");
    ++source_finishes;
}

tunnel_t *routeFixtureOpen(bool combined, void (*on_est)(tunnel_t *, line_t *), const char *settings)
{
    twfWorkerEnvSetup(&env, 8192, 0);
    GSTATE.domain_strategy            = kDsPreferIpV4;
    route_write_count                 = 0;
    route_output                      = NULL;
    source_finishes                   = 0;
    source_node                       = (node_t) {.type                  = (char *) "route-source",
                                                  .name                  = (char *) "route-source",
                                                  .next                  = (char *) "out",
                                                  .flags                 = kNodeFlagChainHead,
                                                  .layer_group           = kNodeLayer4,
                                                  .layer_group_prev_node = kNodeLayerNone,
                                                  .layer_group_next_node = kNodeLayer4Datagram,
                                                  .can_have_next         = true};
    connector_node                    = combined ? nodeTcpUdpConnectorGet() : nodeUdpConnectorGet();
    connector_node.name               = (char *) "out";
    connector_node.node_settings_json = cJSON_Parse(settings);
    twfRequire(connector_node.node_settings_json != NULL, "invalid connector configuration");
    udpLocalBufferSettings(connector_node.node_settings_json);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t *source = tunnelCreate(&source_node, 0, 0);
    connector        = nodemanagerCreateTunnelInstance(&connector_node);
    twfRequire(source != NULL && connector != NULL, "connector fixture construction failed");
    source->fnEstD          = on_est;
    source->fnFinishD = sourceFinish;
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

line_t *routeFixtureCreateLine(tunnel_t *source)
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

void routeFixtureClose(tunnel_t *source, line_t *line)
{
    releaseLine(source, line);
    twfRequireEqualU32(masterpoolGetCheckedOut(chain->masterpool_line_pool), 0, "UDP source retained a line");
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->onWorkerQuiesce(chain->tunnels.tuns[i], 0, context);
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->onWorkerStop(chain->tunnels.tuns[i], 0, context);
    connector->onDestroy(connector, context);
    tunnelDestroy(source);
    tunnelchainDestroy(chain);
    cJSON_Delete(connector_node.node_settings_json);
    memoryFree(connector_node.type);
    twfWorkerEnvTeardown(&env);
}

static void setRoute(line_t *line, const char *ip, uint16_t port)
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
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = (uint8_t) value;
    tunnelNextUpstreamPayload(source, line, buf);
}

static void sendStartupBatch(tunnel_t *source, line_t *trigger)
{
    /* A second line's Est can trigger this same batch on an idle companion. */
    if (batch_target == NULL)
        return;
    line_t *line = batch_target;
    twfRequire(lineCanStartWork(line, source), "UDP batch lost its source");
    setRoute(line, "127.0.0.2", 20002);
    sendByte(source, line, 'B');
    setRoute(line, "127.0.0.3", 20003);
    sendByte(source, line, 'C');
    setRoute(line, "127.0.0.1", 20001);
    twfRequire(route_write_count == 0 && lineRunnableEventCount(line) == 2,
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
    twfSetCase(mode == kEstReversal     ? "packet-balanced UDP preserves each route on reversal from Est"
               : mode == kIdleCompanion ? "packet-balanced UDP preserves each route on an idle companion"
                                        : "UDP routes survive the worker queue and the resolver backlog");
    tunnel_t *source = routeFixtureOpen(combined, sendStartupBatch, udp_settings);
    line_t   *line   = routeFixtureCreateLine(source);
    setRoute(line, "127.0.0.1", 20001);
    batch_target = mode == kEstReversal ? line : NULL;
    if (mode == kResolvingCompanion)
        routeFixtureBeginLookup(source, line);
    else
        tunnelNextUpstreamInit(source, line);
    if (mode != kEstReversal)
    {
        line_t *trigger = routeFixtureCreateLine(source);
        setRoute(trigger, "127.0.0.4", 20004);
        batch_target = line;
        tunnelNextUpstreamInit(source, trigger);
        releaseLine(source, trigger);
    }
    batch_target = NULL;
    if (mode == kResolvingCompanion)
    {
        twfRequire(route_write_count == 0, "UDP datagrams escaped before DNS completion");
        routeFixtureSettleLookup(line);
    }
    twfRequire(lineCanStartWork(line, source) && route_write_count == 2, "UDP batch did not drain after Est");
    sendByte(source, line, 'A');
    twfRequire(route_write_count == 3 && memcmp(route_bytes, "BCA", 3) == 0, "UDP datagrams lost FIFO order");
    twfRequire(route_addresses[0] == htonl(0x7f000002U) && route_ports[0] == 20002 &&
                   route_addresses[1] == htonl(0x7f000003U) && route_ports[1] == 20003 &&
                   route_addresses[2] == htonl(0x7f000001U) && route_ports[2] == 20001,
               "UDP replay lost the admitted destination address, source port, or live route");
    routeFixtureClose(source, line);
    twfRequire(source_finishes == 0, "source close reflected Finish");
}

static void sendNearChargeLimit(tunnel_t *source, line_t *line)
{
    /* The buffer and both inline address contexts fit. Keeping this datagram's
     * allocated source name is what takes it over the charge ceiling. */
    char domain[240];
    memorySet(domain, 'a', sizeof(domain));
    address_context_t *address = lineGetSourceAddressContext(line);
    addresscontextDomainSet(address, domain, sizeof(domain));
    addresscontextSetPort(address, 20002);
    const size_t limit    = kDomainResolverMaxPendingBytes;
    const size_t capacity = limit - sizeof(sbuf_t) - kSbufAllocationAlignment - 256U;
    sbuf_t      *buf      = bufferpoolGetBestFit(lineGetBufferPool(line), capacity, 0);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 'B';
    size_t available          = limit - sbufGetQueueCharge(buf);
    twfRequire(available >= sizeof(domainresolver_datagram_route_t) &&
                   available < sizeof(domainresolver_datagram_route_t) + sizeof(domain) + 1U,
               "route charge fixture missed the owned-domain boundary");
    tunnelNextUpstreamPayload(source, line, buf);
}

static void resolveDuringReplay(tunnel_t *source, line_t *line)
{
    routeFixtureSettleLookup(line);
    twfRequire(! lineTunnelIsAttached(line, connector) && route_write_count == 0,
               "connector Init ran before a fresh dispatch turn");
    discard source;
}

/* Model Router's branch Init under a datagram snapshot. The producer's live
 * route is restored before lookup completion, then changes again before Init. */
static void testFixedRoute(bool cancel)
{
    twfSetCase(cancel ? "source close cancels the prepared UDP endpoint"
                      : "fixed UDP endpoint survives route restoration and a delayed connector Init");
    const char settings[] = "{\"address\":\"initial.test\",\"port\":20001,"
                            "\"dns-behaviour\":{\"resolve\":true,\"mode\":\"native\","
                            "\"strategy\":\"accept-dns-returned-order\"}}";
    tunnel_t  *source     = routeFixtureOpen(false, ignoreSignal, settings);
    line_t    *line       = routeFixtureCreateLine(source);
    setRoute(line, "127.0.0.8", 20008);
    tunnelNextUpstreamInit(source, line);
    setRoute(line, "127.0.0.8", 20008);
    sendNearChargeLimit(source, line);
    domainresolver_lstate_t *ls = lineGetState(line, source->next);
    twfRequire(lineCanStartWork(line, source) && bufferqueueGetEntryCount(&ls->pending) == 1 &&
                   domainresolver_route_queue_t_is_empty(&ls->routes) &&
                   bufferbudgetGetUsage(&ls->pending_budget).charge == bufferqueueGetCharge(&ls->pending),
               "fixed endpoint was charged for an unneeded datagram snapshot");
    if (cancel)
    {
        tunnelCloseFrom(source, line);
        routeFixtureSettleLookup(line);
        twfRequire(! lineIsAlive(line) && route_write_count == 0 &&
                       lineGetDestinationAddressContext(line)->ip_address.u_addr.ip4.addr == htonl(0x7f000008U),
                   "canceled DNS answer escaped to a closed line");
    }
    else
    {
        source->fnEstD = resolveDuringReplay;
        tunnelDownstreamEst(source, line);
        source->fnEstD = ignoreSignal;
        twfRequire(lineGetDestinationAddressContext(line)->ip_address.u_addr.ip4.addr == htonl(0x7f000008U),
                   "initial DNS answer overwrote the producer's restored route");
        setRoute(line, "127.0.0.9", 20009);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(route_write_count == 0 && ls->replay != NULL && ls->pending_source_hold &&
                       bufferqueueGetEntryCount(&ls->pending) == 1,
                   "connector Est did not leave the datagram with the resolver until feedback settled");
        setRoute(line, "127.0.0.10", 20010);
        tunnel_t *receiver = source->next->next;
        tunnelHoldUpstreamInput(receiver, line);
        discard wloopProcessEvents(env.loop, 0);
        twfRequire(route_write_count == 0 && ls->pending_source_hold && bufferqueueGetEntryCount(&ls->pending) == 1 &&
                       tunnelRetryPending(source->next, line, true) && ! ls->replay &&
                       ! tunnelPayloadPending(line, true),
                   "resolver did not park a single writer at the held receiver");
        tunnelReleaseUpstreamInput(receiver, line);
        // The managed writer can hand off the borrowed route on
        // the next independent owner turn. No new input should be required.
        for (unsigned i = 0; i < 4 && ! route_write_count; ++i)
            discard wloopProcessEvents(env.loop, 0);
        twfRequire(route_write_count == 1 && route_bytes[0] == 'B' && route_addresses[0] == htonl(0x7f000001U) &&
                       route_ports[0] == 20001,
                   "delayed connector used the restored route instead of its selected peer");
        sendByte(source, line, 'C');
        twfRequire(route_write_count == 2 && route_bytes[1] == 'C' && route_addresses[1] == route_addresses[0] &&
                       route_ports[1] == route_ports[0],
                   "later datagram lost the fixed peer");
    }
    routeFixtureClose(source, line);
}

static void testPendingClose(bool over_limit)
{
    twfSetCase(over_limit ? "resolver refuses a datagram when its copied route exceeds the charge limit"
                          : "source Finish discards a held datagram and route");
    /* Hold the mocked DNS reply so the resolver owns the queued datagram
     * and route before the connector can establish the line. */
    tunnel_t *source = routeFixtureOpen(false, ignoreSignal, udp_settings);
    line_t *line = routeFixtureCreateLine(source);
    setRoute(line, "127.0.0.1", 20001);
    routeFixtureBeginLookup(source, line);
    setRoute(line, "127.0.0.2", 20002);
    if (over_limit)
        sendNearChargeLimit(source, line);
    else
    {
        sendByte(source, line, 'B');
        twfRequire(tunnelConsumerPaused(source, line, true), "resolver failed to hold its source");
        closeOnPause(source, line);
    }
    twfRequire(! lineIsAlive(line) && route_write_count == 0 && source_finishes == (over_limit ? 1U : 0U),
               "pending datagram close lost or reflected Finish");
    routeFixtureSettleLookup(line);
    routeFixtureClose(source, line);
}

int main(int argc, char **argv)
{
    controlled_udp_sockets = argc == 2 && stringCompare(argv[1], "--local-udp") == 0;
    twfRequire(argc == 1 || controlled_udp_sockets, "unexpected UDP route test argument");
    testStartupBatch(false, kEstReversal);
    testStartupBatch(true, kEstReversal);
    testStartupBatch(false, kIdleCompanion);
    testStartupBatch(true, kIdleCompanion);
    testStartupBatch(false, kResolvingCompanion);
    testStartupBatch(true, kResolvingCompanion);
    testPendingClose(false);
    testPendingClose(true);
    testFixedRoute(true);
    testFixedRoute(false);
    testMutableRouteDuringLookup();
    testPendingPacketAnswers();
    return 0;
}
