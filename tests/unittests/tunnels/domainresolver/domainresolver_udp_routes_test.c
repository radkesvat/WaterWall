/* Drives packet-mode startup through each connector's configured entry. The final
 * datagram handoff is recorded before kernel I/O, so no peer service is needed. */
#include "domainresolver_udp_routes_fixture.h"

#include "DomainResolver/structure.h"
#include "TcpUdpConnector/interface.h"
#include "UdpConnector/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"

unsigned route_write_count;
uint16_t route_ports[8];
uint32_t route_addresses[8];
char     route_bytes[8];

static twf_worker_env_t env;
static node_t           source_node, connector_node;
static tunnel_chain_t  *chain;
static tunnel_t        *connector;
static bool             closed_on_pause;
static bool             close_during_hold;

int __wrap_wioWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer);
int __wrap_wioWriteDatagram(wio_t *io, sbuf_t *buf, const sockaddr_u *peer)
{
    twfRequire(route_write_count < ARRAY_SIZE(route_ports) && peer->sa.sa_family == AF_INET && sbufGetLength(buf) == 1,
               "unexpected UDP output");
    route_ports[route_write_count]     = ntohs(peer->sin.sin_port);
    route_addresses[route_write_count] = peer->sin.sin_addr.s_addr;
    route_bytes[route_write_count++]   = (char) sbufGetRawPtr(buf)[0];
    bufferpoolReuseBuffer(wloopGetBufferPool(weventGetLoop(io)), buf);
    return 1;
}

static void sourcePause(tunnel_t *source, line_t *line)
{
    if (close_during_hold)
    {
        close_during_hold = false;
        tunnelNextUpStreamFinish(source, line);
        lineDestroy(line);
        closed_on_pause = true;
    }
}

static void sourceResume(tunnel_t *source, line_t *line)
{
    discard source;
    discard line;
}

tunnel_t *routeFixtureOpen(bool combined, void (*on_est)(tunnel_t *, line_t *), const char *settings)
{
    twfWorkerEnvSetup(&env, 8192, 0);
    GSTATE.domain_strategy            = kDsPreferIpV4;
    route_write_count                 = 0;
    closed_on_pause                   = false;
    source_node                       = (node_t) {.type = (char *) "route-source", .name = (char *) "route-source"};
    connector_node                    = combined ? nodeTcpUdpConnectorGet() : nodeUdpConnectorGet();
    connector_node.name               = (char *) "out";
    connector_node.node_settings_json = cJSON_Parse(settings);
    twfRequire(connector_node.node_settings_json != NULL, "invalid connector configuration");
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t *source = tunnelCreate(&source_node, 0, 0);
    connector        = nodemanagerCreateTunnelInstance(&connector_node);
    twfRequire(source != NULL && connector != NULL, "connector fixture construction failed");
    source->fnEstD    = on_est;
    source->fnPauseD  = sourcePause;
    source->fnResumeD = sourceResume;
    chain             = tunnelchainCreate(1);
    tunnelBind(source, connector);
    tunnelchainInsert(chain, source);
    connector->onChain(connector, chain);
    uint32_t offset = 0;
    for (uint16_t i = 0; i < chain->tunnels.len; ++i)
        chain->tunnels.tuns[i]->onIndex(chain->tunnels.tuns[i], i, &offset);
    twfRequire(offset == chain->sum_line_state_size, "incorrect chain state layout");
    tunnelchainFinalize(chain);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(chain->finalized && wwStartupSucceeded(result), "fixture chain startup failed");
    return source;
}

line_t *routeFixtureCreateLine(void)
{
    return lineCreate(tunnelchainGetLinePools(chain), 0);
}

void routeFixtureClose(tunnel_t *source, line_t *line)
{
    if (line != NULL)
    {
        tunnelNextUpStreamFinish(source, line);
        lineDestroy(line);
    }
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
    tunnelNextUpStreamPayload(source, line, buf);
}

static void sendStartupBatch(tunnel_t *source, line_t *line)
{
    setRoute(line, "127.0.0.2", 20002);
    sendByte(source, line, 'B');
    if (closed_on_pause)
        return;
    setRoute(line, "127.0.0.3", 20003);
    sendByte(source, line, 'C');
    setRoute(line, "127.0.0.1", 20001);
    twfRequire(route_write_count == 0, "queued packet escaped during connector Init");
}

static void testStartupBatch(bool combined, bool close_early)
{
    tunnel_t *source = routeFixtureOpen(
        combined,
        sendStartupBatch,
        "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\",\"port\":\"src_context->port\"}");
    line_t *line = routeFixtureCreateLine();
    setRoute(line, "127.0.0.1", 20001);
    close_during_hold = close_early;
    lineRef(line);
    tunnelNextUpStreamInit(source, line);
    if (close_early)
    {
        twfRequire(closed_on_pause && ! lineIsAlive(line) && route_write_count == 0,
                   "Finish did not discard held datagram and route");
        lineUnref(line);
        routeFixtureClose(source, NULL);
        return;
    }
    lineUnref(line);
    sendByte(source, line, 'A');
    twfRequire(route_write_count == 3 && memcmp(route_bytes, "BCA", 3) == 0, "UDP datagrams lost FIFO order");
    twfRequire(route_addresses[0] == htonl(0x7f000002U) && route_ports[0] == 20002 &&
                   route_addresses[1] == htonl(0x7f000003U) && route_ports[1] == 20003 &&
                   route_addresses[2] == htonl(0x7f000001U) && route_ports[2] == 20001,
               "UDP replay lost the admitted destination address, source port, or live route");
    routeFixtureClose(source, line);
}

static void closeSource(tunnel_t *source, line_t *line)
{
    discard source;
    lineDestroy(line);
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
    tunnelNextUpStreamPayload(source, line, buf);
}

static void testRouteChargeRefusal(void)
{
    twfSetCase("resolver refuses an admitted buffer when its copied datagram route exceeds the charge limit");
    tunnel_t *source = routeFixtureOpen(
        false,
        sendNearChargeLimit,
        "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\",\"port\":\"src_context->port\"}");
    source->fnFinD = closeSource;
    line_t *line   = routeFixtureCreateLine();
    setRoute(line, "127.0.0.1", 20001);
    lineRef(line);
    tunnelNextUpStreamInit(source, line);
    twfRequire(! lineIsAlive(line) && route_write_count == 0, "route charge refusal left the line or datagram live");
    lineUnref(line);
    routeFixtureClose(source, NULL);
}

int main(void)
{
    twfSetCase("packet-balanced UDP preserves each queued datagram's route through Init and Finish");
    testStartupBatch(false, false);
    testStartupBatch(true, false);
    testStartupBatch(false, true);
    testRouteChargeRefusal();
    testMutableRouteDuringLookup();
    return 0;
}
