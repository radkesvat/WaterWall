/*
 * Real creator → private DomainResolver → UdpConnector. Each normal line
 * carries one logical destination. The connector borrows that line and
 * owns the complete physical target list and both family sockets.
 * CTest: waterwall.udpconnector_sockets_unit and waterwall.udpconnector_activity_unit
 */
#include "UdpConnector/interface.h"
#include "UdpConnector/structure.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/adapter_feedback.h"
#include "fixtures/protocols/udp_splice_fixture.h"
#include "fixtures/worker_shutdown.h"
#include "wloop_internal.h"

#if defined(OS_LINUX)
#include <dirent.h>

#include "fixtures/protocols/udp_local_socket.h"
#include "udp_activity.h"

static bool       g_fail_wio_read;
static uint32_t   write_calls;
static sockaddr_u sent_to;
static int        sent_fd;

typedef enum idle_timer_stop_e
{
    kIdleTimerStopNone,
    kIdleTimerStopBeforeAdd,
    kIdleTimerStopAfterAdd,
} idle_timer_stop_e;

static idle_timer_stop_e g_idle_timer_stop;

int       __real_wioRead(wio_t *io);
int       __wrap_wioRead(wio_t *io);
int       __real_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local);
int       __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local);
wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);

wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat)
{
    const idle_timer_stop_e stage = g_idle_timer_stop;
    g_idle_timer_stop             = kIdleTimerStopNone;
    if (stage == kIdleTimerStopBeforeAdd)
    {
        twfRequire(! wloopIsQuiescing(loop), "timer refusal fixture already quiesced");
        wloopBeginQuiesce(loop);
    }
    wtimer_t *timer = __real_wtimerAdd(loop, cb, timeout, repeat);
    if (stage == kIdleTimerStopBeforeAdd)
        twfRequire(timer == NULL, "quiescing owner admitted a timer");
    if (stage == kIdleTimerStopAfterAdd)
    {
        twfRequire(timer != NULL, "failed to create timer before exclusive quiescence");
        wloopBeginQuiesce(loop);
    }
    return timer;
}

int __wrap_wioRead(wio_t *io)
{
    if (g_fail_wio_read)
    {
        g_fail_wio_read = false;
        wioClose(io);
        return -1;
    }
    return __real_wioRead(io);
}

int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local)
{
    twfRequire(peer_addr != NULL && ! local, "connector needs an explicit target");
    ++write_calls;
    sent_to = *peer_addr;
    sent_fd = wioGetFD(io);
    return __real_wioWriteDatagramChecked(io, buf, peer_addr, local);
}

static uint32_t countOpenFileDescriptors(void)
{
    DIR *dir = opendir("/proc/self/fd");
    twfRequire(dir != NULL, "failed to inspect /proc/self/fd");

    uint32_t count = 0;
    while (readdir(dir) != NULL)
    {
        ++count;
    }
    closedir(dir);
    return count;
}
#endif

enum
{
    kTestLargeBuffer = 8192,
    kBurstCount      = 16
};

typedef struct test_fixture_s
{
    twf_worker_env_t env;
    node_t           source_node, connector_node;
    tunnel_t        *prev, *connector, *eager;
    tunnel_chain_t  *chain;
    unsigned         est_calls, payload_calls, finish_calls;
    line_t          *last_payload_line;
    char             last_payload_data[64];
    size_t           last_payload_len;
    line_t          *close_sibling;
    hash_t           expiring_key;
    bool             check_receive_order, transient_hold;
} test_fixture_t;

static uint64_t draw_value, draw_total;
static unsigned draw_calls;

static uint64_t draw(uint64_t total)
{
    twfRequire(draw_value < total, "weighted draw out of range");
    draw_total = total;
    ++draw_calls;
    return draw_value;
}

static void testDestinationSetting(const char *address, const char *port, bool accepted, uint16_t expected_port_min,
                                   uint16_t expected_port_max)
{
    for (unsigned weighted = 0; weighted < 2; ++weighted)
    {
        cJSON *settings    = cJSON_CreateObject();
        cJSON *destination = settings;
        if (weighted)
        {
            cJSON *destinations = cJSON_AddArrayToObject(settings, "addresses");
            destination         = cJSON_CreateObject();
            twfRequire(cJSON_AddItemToArray(destinations, destination), "add destination fixture");
            cJSON_AddNumberToObject(destination, "weight", 1);
        }
        cJSON_AddStringToObject(destination, "address", address);
        if (port != NULL)
            cJSON_AddStringToObject(destination, "port", port);
        else
            cJSON_AddNumberToObject(destination, "port", 53);

        node_t node = {
            .name = (char *) "udp-constructor-test", .type = (char *) "UdpConnector", .node_settings_json = settings};
        ww_startup_context_t startup = {0};
        wwStartupContextBegin(&startup);
        tunnel_t           *t           = udpconnectorTunnelCreate(&node);
        ww_startup_result_t result      = wwStartupContextEnd(&startup);
        const bool          constructed = t != NULL;
        if (constructed)
        {
            udpconnector_tstate_t *state = tunnelGetState(t);
            if (accepted)
            {
                twfRequire(wwStartupSucceeded(result), "valid UDP destination recorded a startup failure");
                twfRequire(state->destinations_count == 1 && state->destinations_weight_total == 1,
                           "single and weighted syntax must use the same selector");
                const address_context_t *context = &state->destinations[0].constant_dest_addr;
                twfRequire(addresscontextIsDomain(context) && context->domain_len == strlen(address) &&
                               memcmp(context->domain, address, strlen(address)) == 0,
                           "UDP domain length was narrowed or domain bytes changed");
                if (port != NULL)
                {
                    const udpconnector_destination_t *entry    = &state->destinations[0];
                    const dynamic_value_t            *selected = &entry->dest_port_selected;
                    const uint16_t                    port_min = entry->random_dest_port_x;
                    const uint16_t                    port_max = entry->random_dest_port_y;
                    twfRequire(selected->status == kDvsRandom && port_min == expected_port_min &&
                                   port_max == expected_port_max,
                               "random UDP port range lost digits or changed its bounds");
                }
            }
            udpconnectorTunnelDestroy(t, wwLifecycleStartupRollback());
        }
        cJSON_Delete(settings);
        twfRequire(constructed == accepted,
                   "UDP constructor accepted malformed destination or rejected a valid boundary");
    }
}

static void testDomainSettings(void)
{
    char domain[258];
    memset(domain, 'a', sizeof(domain));
    for (size_t length = 255; length <= 257; ++length)
    {
        twfSetCase("UdpConnector domain length boundary");
        domain[length] = '\0';
        testDestinationSetting(domain, NULL, length == 255, 0, 0);
        domain[length] = 'a';
    }
    twfSetCase("UdpConnector empty address");
    testDestinationSetting("", NULL, false, 0, 0);
}

static void testRandomPortSettings(void)
{
    const struct
    {
        const char *port;
        uint16_t    minimum;
        uint16_t    maximum;
    } valid[] = {{"random(1000,2000)", 1000, 2000}, {"random(1,2)", 1, 2}, {"random(65535,65535)", 65535, 65535}};
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
    {
        twfSetCase(valid[i].port);
        testDestinationSetting("example.test", valid[i].port, true, valid[i].minimum, valid[i].maximum);
    }
    const char *invalid[] = {"random(1000,2000)tail",
                             "random(0,2)",
                             "random(1,65536)",
                             "random(2,1)",
                             "random(,2)",
                             "random(1,)",
                             "random(1,2"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        twfSetCase(invalid[i]);
        testDestinationSetting("example.test", invalid[i], false, 0, 0);
    }
}

static void prevDownstreamEst(tunnel_t *t, line_t *l)
{
    test_fixture_t *fixture = *(test_fixture_t **) tunnelGetState(t);
    twfRequire(lineCanStartWork(l, fixture->connector), "Est before the connector joined");
    ++fixture->est_calls;
}

static input_result_t prevDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t         *buf        = inputTake(input);
    test_fixture_t *fixture    = *(test_fixture_t **) tunnelGetState(t);
    unsigned        i          = fixture->payload_calls++;
    fixture->last_payload_line = l;
    size_t len                 = sbufGetLength(buf);
    twfRequire(fixture->est_calls && len < sizeof(fixture->last_payload_data), "reply before Est or oversized reply");
    memoryCopy(fixture->last_payload_data, sbufGetRawPtr(buf), len);
    fixture->last_payload_data[len] = '\0';
    fixture->last_payload_len       = len;
    if (i == 0 && fixture->transient_hold)
    {
        // The last dequeue precedes entry. Releasing now has no parked
        // backlog to keep the level asserted through the next replay.
        tunnelHoldDownstreamInput(t, l);
        tunnelReleaseDownstreamInput(t, l);
        twfRequire(! tunnelConsumerPaused(fixture->connector, l, false), "transient hold remained visible");
    }
    if (fixture->check_receive_order)
    {
        twfRequire(i < kBurstCount && (i == 1 ? len == 0 : len == 1 && sbufReadUI8(buf) == 'A' + i) &&
                       lineGetDestinationAddressContext(l)->port == 22000,
                   "burst lost the original line, order or datagram boundary");
    }
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static udpconnector_worker_t *fixtureWorker(test_fixture_t *f)
{
    udpconnector_tstate_t *ts = tunnelGetState(f->connector);
    return &ts->workers[getCurrentWorkerWID()];
}

static void prevDownstreamFinish(tunnel_t *t, line_t *l)
{
    discard         l;
    test_fixture_t *fixture = *(test_fixture_t **) tunnelGetState(t);
    ++fixture->finish_calls;
    if (fixture->expiring_key != 0)
        twfRequire(! localidletableGetIdleItemByHash(fixtureWorker(fixture)->idle_table, fixture->expiring_key),
                   "expired line was still indexed during its Finish");
    if (fixture->close_sibling)
    {
        line_t *other          = fixture->close_sibling;
        fixture->close_sibling = NULL;
        twfRequire(lineCanStartWork(other, t), "terminal close reached an unrelated line");
        tunnelCloseFrom(t, other);
        twfRequire(! lineCanStartWork(other, t) && lineIsAlive(other), "sibling close ran inside Finish");
    }
}

/* Also used in a two-worker environment. */
static void createFixturePath(test_fixture_t *fixture, const char *settings)
{
    fixture->source_node = (node_t) {.type = (char *) "UDP-test-owner", .flags = kNodeFlagSupportsSplice};
    fixture->prev        = tunnelCreate(&fixture->source_node, sizeof(test_fixture_t *), 0);
    twfRequire(fixture->prev != NULL, "failed to create prev tunnel");
    *(test_fixture_t **) tunnelGetState(fixture->prev) = fixture;

    fixture->prev->fnEstD     = prevDownstreamEst;
    fixture->prev->fnPayloadD = prevDownstreamPayload;
    fixture->prev->fnFinishD  = prevDownstreamFinish;

    fixture->connector_node                    = nodeUdpConnectorGet();
    fixture->connector_node.name               = (char *) "udp-test";
    fixture->connector_node.node_settings_json = cJSON_Parse(settings);
    twfRequire(fixture->connector_node.node_settings_json != NULL, "invalid UDP fixture settings");
#ifdef OS_LINUX
    udpLocalBufferSettings(fixture->connector_node.node_settings_json);
#endif
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    fixture->connector = udpconnectorTunnelCreate(&fixture->connector_node);
    twfRequire(fixture->connector != NULL, "failed to create UdpConnector tunnel");
    tunnel_t *resolver = udpconnectorTunnelGetEntryTunnel(fixture->connector);
    if (fixture->eager)
        tunnelBind(fixture->prev, fixture->eager);
    tunnelBind(fixture->eager ? fixture->eager : fixture->prev, resolver);
    tunnelBind(resolver, fixture->connector);
    tunnel_t *path[] = {fixture->prev, resolver, fixture->connector, fixture->eager};
    fixture->chain   = twfChainCreateForWorkers(path, fixture->eager ? 4 : 3, false, getWorkersCount());
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "fixture startup failed");
}

static void setupFixtureSettings(test_fixture_t *fixture, const char *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    draw_calls = 0;
    draw_value = draw_total = 0;
#ifdef OS_LINUX
    write_calls = 0;
    activitySetup();
#endif
    twfWorkerEnvSetup(&fixture->env, kTestLargeBuffer, 0);
    createFixturePath(fixture, settings);
}

static void setupFixtureMode(test_fixture_t *fixture, enum udpconnector_balance_mode_e mode)
{
    setupFixtureSettings(
        fixture,
        mode == kUdpConnectorBalanceModeConnection
            ? "{\"address\":\"dest_context->address\",\"port\":\"dest_context->port\"}"
            : "{\"balance-mode\":\"packet\",\"address\":\"dest_context->address\",\"port\":\"dest_context->port\"}");
}

static void drainFixtureWorker(test_fixture_t *fixture)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    twfBeginWorkerQuiesce(&fixture->env.worker);
    fixture->connector->onWorkerQuiesce(fixture->connector, 0, context);
    twfDrainWorkerDispatch(&fixture->env.worker);
    fixture->connector->onWorkerStop(fixture->connector, 0, context);
}

static void destroyFixturePath(test_fixture_t *fixture)
{
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    if (fixture->eager)
        tunnelDestroy(fixture->eager);
    udpconnectorTunnelDestroy(fixture->connector, wwLifecycleProcessShutdown());
    cJSON_Delete(fixture->connector_node.node_settings_json);
    memoryFree(fixture->connector_node.type);
}

static void teardownFixture(test_fixture_t *fixture)
{
    udpconnector_worker_t *worker = fixtureWorker(fixture);
    twfRequire(! worker->head && (! worker->idle_table || ! localidletableGetItemCount(worker->idle_table)),
               "cleanup retained an idle item or attached connector");
    if (! wloopIsQuiescing(fixture->env.loop))
        drainFixtureWorker(fixture);
    twfRequire(! worker->idle_table && ! worker->head, "worker stop retained active UDP state");
    destroyFixturePath(fixture);
    twfWorkerEnvTeardown(&fixture->env);
}

static line_t *prepareFixtureLine(test_fixture_t *fixture, const char *address, uint16_t port, bool pinned)
{
    line_t            *l           = twfObservedLine(fixture->prev);
    address_context_t *destination = lineGetDestinationAddressContext(l);
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, address, port, IP_PROTO_UDP), "bad test address");
    addresscontextSetDestinationPinned(destination, pinned);
    return l;
}

static line_t *startFixtureLine(test_fixture_t *fixture, const char *address, uint16_t port, bool pinned)
{
    line_t *l = prepareFixtureLine(fixture, address, port, pinned);
    tunnelNextUpstreamInit(fixture->prev, l);
    return l;
}

static line_t *createAndInitLineIpv4(test_fixture_t *fixture, const char *ip_str, uint16_t port)
{
    line_t *line = startFixtureLine(fixture, ip_str, port, false);
    twfRequire(lineCanStartWork(line, fixture->connector), "expected attached connector");
    return line;
}

static void closeFixtureLine(tunnel_t *owner, line_t *line)
{
    tunnelCloseFrom(owner, line);
    twfReleaseObservedLine(line);
}

static sbuf_t *makeDatagram(test_fixture_t *fixture, const char *msg)
{
    discard fixture;
    sbuf_t *buf = bufferpoolGetLargeBuffer(getCurrentWorkerBufferPool());
    size_t  len = stringLength(msg);
    memoryCopy(sbufGetMutablePtr(buf), msg, len);
    sbufSetLength(buf, (uint32_t) len);
    return buf;
}

static void receiveFrom(test_fixture_t *f, wio_t *io, sockaddr_u from, const char *body)
{
    wioSetPeerAddr(io, &from.sa, sockaddrLen(&from));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(f, body));
}

static void expectReply(test_fixture_t *f, line_t *line, wio_t *io, sockaddr_u from, const char *body)
{
    unsigned before = f->payload_calls;
    receiveFrom(f, io, from, body);
    twfRequire(f->payload_calls == before + 1 && f->last_payload_line == line &&
                   f->last_payload_len == stringLength(body) && stringCompare(f->last_payload_data, body) == 0,
               "reply reached the wrong client or changed bytes");
}

static void expectSend(test_fixture_t *f, line_t *line, unsigned index, uint64_t value, const char *body)
{
    udpconnector_lstate_t *ls = lineGetState(line, f->connector);
    twfRequire(index < ls->target_count, "expected target missing");
    const sockaddr_u *target = &ls->targets[index].addr;
    wio_t            *io     = target->sa.sa_family == AF_INET ? ls->v4 : ls->v6;
    twfRequire(io != NULL, "target family was not ready before the send");
    unsigned draws = draw_calls;
#ifdef OS_LINUX
    unsigned writes = write_calls;
#endif
    draw_value = value;
    tunnelNextUpstreamPayload(f->prev, line, makeDatagram(f, body));
    twfRequire(lineCanStartWork(line, f->connector) && ls->targets[index].used &&
                   draw_calls == draws + (ls->target_count > 1) &&
                   (ls->target_count == 1 || draw_total == ls->total_weight),
               "send chose a different peer, drew more than once or lost its line");
#ifdef OS_LINUX
    twfRequire(write_calls == writes + 1 && sent_fd == wioGetFD(io) &&
                   memoryCompare(&sent_to, target, sockaddrLen(&sent_to)) == 0,
               "write changed the target or retried the datagram");
#endif
}

static void testPrivateSockets(udpconnector_balance_mode_e mode)
{
    twfSetCase("UDP sockets and accepted peers are private to each line");
    test_fixture_t f;
    setupFixtureMode(&f, mode);
    line_t                *a  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t                *b  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t                *c  = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    udpconnector_lstate_t *la = lineGetState(a, f.connector);
    udpconnector_lstate_t *lb = lineGetState(b, f.connector);
    udpconnector_lstate_t *lc = lineGetState(c, f.connector);
    twfRequire(f.est_calls == 3 && ! draw_calls && localidletableGetItemCount(fixtureWorker(&f)->idle_table) == 3,
               "each new UDP line needs its own idle item and Est");
    const uint16_t port_a = sockaddrPort(wioGetLocaladdrU(la->v4));
    const uint16_t port_b = sockaddrPort(wioGetLocaladdrU(lb->v4));
    const uint16_t port_c = sockaddrPort(wioGetLocaladdrU(lc->v4));
    twfRequire(port_a && port_b && port_c && port_a != port_b && port_b != port_c && port_a != port_c && ! la->v6 &&
                   ! lb->v6 && ! lc->v6 && weventGetUserdata(la->v4) == la && weventGetUserdata(lb->v4) == lb &&
                   weventGetUserdata(lc->v4) == lc,
               "private IPv4 WIO ownership is wrong");

    const sockaddr_u peer = la->targets[0].addr;
    expectSend(&f, a, 0, 0, "aa");
    receiveFrom(&f, lb->v4, peer, "unused on B");
    expectSend(&f, b, 0, 0, "bb");
    expectSend(&f, c, 0, 0, "");
    receiveFrom(&f, la->v4, lc->targets[0].addr, "wrong port");
    sockaddr_u foreign = {0};
    twfRequire(sockaddrSetIpAddressPort(&foreign, "127.0.0.2", 20001) == 0, "bad fixture address");
    receiveFrom(&f, la->v4, foreign, "wrong address");
    twfRequire(! f.payload_calls && ! draw_calls, "unexpected UDP peer accepted or single-target draw");
    expectReply(&f, b, lb->v4, peer, "B first");
    tunnelHoldDownstreamInput(f.prev, b);
    receiveFrom(&f, lb->v4, peer, "dropped");
    expectReply(&f, a, la->v4, peer, "A second");
    tunnelReleaseDownstreamInput(f.prev, b);
    const int fd = wioGetFD(la->v4);
    closeFixtureLine(f.prev, a);
    twfRequire(! wioExists(f.env.loop, fd) && ! f.finish_calls && f.payload_calls == 2,
               "owner Finish left a socket, replayed paused bytes or reflected");
    expectReply(&f, b, lb->v4, peer, "B still active");
    expectReply(&f, c, lc->v4, lc->targets[0].addr, "");
    twfRequire(f.est_calls == 3, "receive issued a second Est");
    closeFixtureLine(f.prev, b);
    closeFixtureLine(f.prev, c);
    teardownFixture(&f);
}

static const char packet_settings[] =
    "{\"balance-mode\":\"packet\",\"dns-behaviour\":{\"resolve\":false},\"addresses\":["
    "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":3},"
    "{\"address\":\"unresolved.test\",\"port\":20002,\"weight\":5},"
    "{\"address\":\"0.0.0.0\",\"port\":20002,\"weight\":1},"
    "{\"address\":\"127.0.0.1\",\"port\":20003,\"weight\":1}]}";

static void testPacketWeights(void)
{
    twfSetCase("UDP packet mode prepares all targets and draws from survivors from the first datagram");
    test_fixture_t f;
    setupFixtureSettings(&f, packet_settings);
    line_t            *line    = twfObservedLine(f.prev);
    address_context_t *logical = lineGetDestinationAddressContext(line);
    addresscontextDomainSetByString(logical, "original.test");
    addresscontextSetPort(logical, 22000);
    addresscontextSetTransportOffer(logical, kAddressContextTransportBoth);
    tunnelNextUpstreamInit(f.prev, line);
    udpconnector_lstate_t *ls = lineGetState(line, f.connector);
    twfRequire(! draw_calls && f.est_calls == 1 && ls->target_count == 2 && ls->total_weight == 4 &&
                   ls->targets[0].cumulative_weight == 3 && ls->targets[1].cumulative_weight == 4 &&
                   sockaddrPort(&ls->targets[0].addr) == 20001 && sockaddrPort(&ls->targets[1].addr) == 20003 &&
                   ! ls->targets[0].used && ! ls->targets[1].used && ls->v4 && ! ls->v6 &&
                   addresscontextGetTransportOffer(logical) == kAddressContextTransportUdp,
               "disabled DNS affected a numeric target or packet Init preselected a destination");
    expectSend(&f, line, 0, 0, "a");
    receiveFrom(&f, ls->v4, ls->targets[1].addr, "unused");
    twfRequire(! f.payload_calls, "admitted a candidate before use");
    expectSend(&f, line, 1, 3, "b");
    expectReply(&f, line, ls->v4, ls->targets[1].addr, "reply B");
    expectReply(&f, line, ls->v4, ls->targets[0].addr, "reply A");
    expectSend(&f, line, 0, 1, "");
    expectSend(&f, line, 0, 2, "repeat");
    expectReply(&f, line, ls->v4, ls->targets[1].addr, "late B");
    twfRequire(f.est_calls == 1 && addresscontextIsDomain(logical) &&
                   stringCompare(logical->domain, "original.test") == 0 && logical->port == 22000,
               "packet mode leaked a physical endpoint onto the line");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

static void testSelectors(void)
{
    twfSetCase("all UDP selectors read the same input and use the listener port");
    test_fixture_t f;
    setupFixtureSettings(&f,
                         "{\"balance-mode\":\"packet\",\"adresses\":["
                         "{\"address\":\"127.0.0.1\",\"port\":\"random(15000,35000)\",\"weight\":1},"
                         "{\"address\":\"src_context->address\",\"port\":\"dest_context->port\",\"weight\":2},"
                         "{\"address\":\"dest_context->address\",\"port\":\"src_context->port\",\"weight\":3},"
                         "{\"address\":\"127.0.0.3\",\"port\":11001,\"weight\":4}]}");
    line_t *line                              = twfObservedLine(f.prev);
    line->routing_context.peer_source_port    = 40022;
    line->routing_context.local_listener_port = 11001;
    twfRequire(
        addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(line), "127.0.0.2", 11001, IP_PROTO_UDP) &&
            addresscontextSetIpAddressPortProtocol(
                lineGetDestinationAddressContext(line), "127.0.0.3", 22002, IP_PROTO_UDP),
        "bad selector input");
    tunnelNextUpstreamInit(f.prev, line);
    udpconnector_lstate_t *ls = lineGetState(line, f.connector);
    twfRequire(! draw_calls && ls->target_count == 4 && ls->total_weight == 10,
               "duplicate numeric targets lost their weights");
    const uint16_t random_port = sockaddrPort(&ls->targets[0].addr);
    twfRequire(random_port >= 15000 && random_port <= 35000 &&
                   ls->targets[1].addr.sin.sin_addr.s_addr == htonl(0x7f000002) &&
                   sockaddrPort(&ls->targets[1].addr) == 22002 &&
                   ls->targets[2].addr.sin.sin_addr.s_addr == htonl(0x7f000003) &&
                   sockaddrPort(&ls->targets[2].addr) == 11001 && sockaddrPort(&ls->targets[3].addr) == 11001,
               "context selector used a sibling candidate or the remote client port");
    expectSend(&f, line, 0, 0, "first");
    expectSend(&f, line, 1, 1, "second");
    expectSend(&f, line, 2, 5, "third");
    expectSend(&f, line, 3, 6, "duplicate");
    expectSend(&f, line, 0, 0, "first again");
    twfRequire(sockaddrPort(&ls->targets[0].addr) == random_port, "random port was redrawn");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

static void testNumericBounds(void)
{
    twfSetCase("UDP weight and port must fit before narrowing");
    const char *invalid[] = {
        "{\"address\":\"127.0.0.1\",\"port\":4294967297}",
        "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":53,\"weight\":4294967296}]}",
        "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":53,\"weight\":0}]}",
        "{\"addresses\":[{\"address\":\"127.0.0.1\",\"port\":53,\"weight\":1.5}]}",
    };
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node_t node = {.name               = (char *) "udp-bounds",
                       .type               = (char *) "UdpConnector",
                       .node_settings_json = cJSON_Parse(invalid[i])};
        twfRequire(node.node_settings_json != NULL, "invalid constructor fixture JSON");
        ww_startup_context_t startup = {0};
        wwStartupContextBegin(&startup);
        tunnel_t *connector = udpconnectorTunnelCreate(&node);
        discard   wwStartupContextEnd(&startup);
        twfRequire(! connector, "constructor narrowed an invalid destination value");
        cJSON_Delete(node.node_settings_json);
    }
    test_fixture_t f;
    setupFixtureSettings(&f,
                         "{\"balance-mode\":\"packet\",\"addresses\":["
                         "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":4294967295},"
                         "{\"address\":\"127.0.0.1\",\"port\":20002,\"weight\":4294967295}]}");
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    twfRequire(ls->total_weight == 2ULL * UINT32_MAX && ls->targets[0].cumulative_weight == UINT32_MAX,
               "aggregate weight was narrowed");
    expectSend(&f, line, 0, UINT32_MAX - 1, "last A");
    expectSend(&f, line, 1, UINT32_MAX, "first B");
    expectSend(&f, line, 1, 2ULL * UINT32_MAX - 1, "last B");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

static void testIngressLimits(void)
{
    twfSetCase("one UDP ingress FIFO has independent byte and allocation ceilings");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    line_t        *line  = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udp_ingress_t *queue = NULL;
    enum
    {
        chunk       = 32768,
        empty_count = 16
    };
    for (unsigned i = 0; i < kUdpIngressMaxBytes / chunk; ++i)
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(chunk));
        sbufSetLength(buf, chunk);
        twfRequire(udpIngressHold(&queue, line, false, buf), "exact byte fit rejected");
    }
    twfRequire(bufferbudgetGetUsage(&queue->budget).bytes == kUdpIngressMaxBytes &&
                   ! udpIngressHold(&queue, line, false, makeDatagram(&f, "x")) &&
                   udpIngressHold(&queue, line, false, makeDatagram(&f, "")),
               "one-byte overflow accepted or empty datagram charged as data");
    udpIngressDrop(&queue, line, f.connector);

    // Empty records consume metadata and buffer capacity. Spread overhead
    // over a full set of aligned allocations so the last one fits exactly.
    const size_t overhead = sizeof(sbuf_t) + kSbufAllocationAlignment + sizeof(udp_ingress_packet_t) + sizeof(void *);
    const size_t last     = kUdpIngressMaxCharge - empty_count * overhead - (empty_count - 1) * kCpuLineCacheSize;
    for (unsigned i = 0; i < empty_count; ++i)
    {
        sbuf_t *buf = twfTrackAcquired(sbufCreate(i + 1 == empty_count ? last : kCpuLineCacheSize));
        twfRequire(udpIngressHold(&queue, line, false, buf), "exact empty datagram fit rejected");
    }
    twfRequire(bufferbudgetGetUsage(&queue->budget).charge == kUdpIngressMaxCharge &&
                   ! udpIngressHold(&queue, line, false, makeDatagram(&f, "")),
               "empty datagram escaped the ingress charge ceiling");
    for (unsigned i = 0; i < empty_count; ++i)
    {
        udp_ingress_packet_t packet = udpIngressPop(&queue);
        lineReuseBuffer(line, packet.buf);
    }
    twfRequire(! queue, "last pop did not settle ingress");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

static void testFixedAndPinned(void)
{
    twfSetCase("connection mode makes exactly one draw with no fallback");
    test_fixture_t f;
    setupFixtureSettings(&f,
                         "{\"dns-behaviour\":{\"resolve\":false},\"destinations\":["
                         "{\"address\":\"missing.test\",\"port\":20001,\"weight\":2},"
                         "{\"address\":\"127.0.0.1\",\"port\":20002,\"weight\":1}]}");
    draw_value     = 1;
    line_t *failed = startFixtureLine(&f, "127.0.0.1", 22000, false);
    twfRequire(! lineIsAlive(failed) && ! f.est_calls && f.finish_calls == 1 && draw_calls == 1 && draw_total == 3,
               "unusable connection target fell back to another entry");
    twfReleaseObservedLine(failed);
    draw_value                  = 2;
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    twfRequire(f.est_calls == 1 && draw_calls == 2 && ls->target_count == 1 &&
                   sockaddrPort(&ls->targets->addr) == 20002 && lineGetDestinationAddressContext(line)->port == 22000,
               "fixed selection changed logical identity");
    expectSend(&f, line, 0, 0, "fixed");
    expectSend(&f, line, 0, 1, "fixed again");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);

    twfSetCase("pinned UDP endpoints bypass packet balancing without changing DNS origin");
    setupFixtureSettings(&f, packet_settings);
    line                           = twfObservedLine(f.prev);
    address_context_t *destination = lineGetDestinationAddressContext(line);
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, "127.0.0.2", 53, IP_PROTO_UDP), "bad pinned IP");
    addresscontextSetDestinationPinned(destination, true);
    addresscontextSetResolverDns(destination, true);
    tunnelNextUpstreamInit(f.prev, line);
    ls = lineGetState(line, f.connector);
    twfRequire(f.est_calls == 1 && ! draw_calls && ls->target_count == 1 && sockaddrPort(&ls->targets->addr) == 53 &&
                   ls->targets->addr.sin.sin_addr.s_addr == htonl(0x7f000002) &&
                   ! addresscontextDestinationIsPinned(destination) && addresscontextIsResolverDns(destination),
               "pinned endpoint or DNS origin was changed");
    expectSend(&f, line, 0, 0, "dns");
    closeFixtureLine(f.prev, line);
    failed = startFixtureLine(&f, "127.0.0.2", 0, true);
    twfRequire(! lineIsAlive(failed) && f.finish_calls == 1 && f.est_calls == 1 && ! draw_calls,
               "pinned endpoint without a port fell back to the list");
    twfReleaseObservedLine(failed);
    teardownFixture(&f);
}

static const char mixed_settings[] = "{\"balance-mode\":\"packet\",\"addresses\":["
                                     "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":2},"
                                     "{\"address\":\"::1\",\"port\":20002,\"weight\":3},"
                                     "{\"address\":\"127.0.0.1\",\"port\":20003,\"weight\":5}]}";

static void testMixedFamily(bool lose_ipv6)
{
    twfSetCase("both UDP families ready at Est, terminal socket loss stays local");
    test_fixture_t f;
    setupFixtureSettings(&f, mixed_settings);
    line_t                *a     = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    line_t                *b     = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls    = lineGetState(a, f.connector);
    udpconnector_lstate_t *other = lineGetState(b, f.connector);
    twfRequire(ls->target_count == 3 && ls->total_weight == 10 && f.est_calls == 2 && ls->v4 && ls->v6 &&
                   ls->v4 != other->v4 && ls->v6 != other->v6 && weventGetUserdata(ls->v4) == ls &&
                   weventGetUserdata(ls->v6) == ls && ! draw_calls,
               "mixed setup did not allocate one private socket per family");
    const int fd4 = wioGetFD(ls->v4), fd6 = wioGetFD(ls->v6);
    expectSend(&f, a, 1, 4, "v6");
    expectSend(&f, a, 0, 1, "v4");
    expectSend(&f, b, 0, 0, "sibling");
    sockaddr_u foreign = ls->targets[1].addr;
    ++foreign.sin6.sin6_scope_id;
    receiveFrom(&f, ls->v6, foreign, "wrong scope");
    receiveFrom(&f, ls->v4, ls->targets[1].addr, "wrong socket");
    receiveFrom(&f, other->v6, ls->targets[1].addr, "not used on this line");
    twfRequire(! f.payload_calls, "accepted an unsolicited IPv6 datagram");
    expectReply(&f, a, ls->v4, ls->targets[0].addr, "v4");
    expectReply(&f, a, ls->v6, ls->targets[1].addr, "v6");
    wioClose(lose_ipv6 ? ls->v6 : ls->v4);
    twfRequire(! wioExists(f.env.loop, fd4) && ! wioExists(f.env.loop, fd6) && ! lineIsAlive(a) &&
                   f.finish_calls == 1 && fixtureWorker(&f)->head == other && ! other->next && ! other->prev,
               "terminal loss left a family open or retired the wrong slot");
    twfReleaseObservedLine(a);
    expectReply(&f, b, other->v4, other->targets->addr, "alive");
    closeFixtureLine(f.prev, b);
    teardownFixture(&f);
}

static void testFamilyRefusal(void)
{
    twfSetCase("failed source address family excludes all its targets");
    test_fixture_t f;
    setupFixtureSettings(&f,
                         "{\"source-ip\":\"127.0.0.1\",\"balance-mode\":\"packet\",\"addresses\":["
                         "{\"address\":\"127.0.0.1\",\"port\":20001,\"weight\":2},"
                         "{\"address\":\"::1\",\"port\":20002,\"weight\":3},"
                         "{\"address\":\"127.0.0.1\",\"port\":20003,\"weight\":5}]}");
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    twfRequire(f.est_calls == 1 && ls->target_count == 2 && ls->total_weight == 7 &&
                   ls->targets[0].cumulative_weight == 2 && ls->targets[1].cumulative_weight == 7 && ls->v4 &&
                   ! ls->v6 && wioGetLocaladdrU(ls->v4)->sin.sin_addr.s_addr == htonl(0x7f000001),
               "source bind constraint was relaxed or excluded targets retained weight");
    expectSend(&f, line, 1, 2, "second");
    expectSend(&f, line, 0, 1, "first");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

#if defined(OS_LINUX)
static void testInterfaceFallback(void)
{
    // Exercise the non-device-binding path with the Linux loopback interface.
    const struct
    {
        const char *interface;
        const char *source;
        bool        accepted;
    } cases[] = {
        {"lo", "127.0.0.2", false},
        {"ww-no-such-device", "127.0.0.1", false},
        {"lo", "::1", false},
        {"lo", "0.0.0.0", true},
        {"lo", "127.0.0.1", true},
    };
    g_udpconnector_test_interface_fallback = true;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        char settings[256];
        snprintf(settings,
                 sizeof(settings),
                 "{\"address\":\"dest_context->address\",\"port\":53,\"interface\":\"%s\",\"source-ip\":\"%s\"}",
                 cases[i].interface,
                 cases[i].source);
        twfSetCase(settings);
        test_fixture_t f;
        setupFixtureSettings(&f, settings);
        line_t *line = startFixtureLine(&f, cases[i].source[0] == ':' ? "::1" : "127.0.0.1", 53, false);
        if (cases[i].accepted)
        {
            udpconnector_lstate_t *ls = lineGetState(line, f.connector);
            twfRequire(f.est_calls == 1 && ls->v4 && ! ls->v6 &&
                           wioGetLocaladdrU(ls->v4)->sin.sin_addr.s_addr == htonl(0x7f000001),
                       "interface fallback did not bind the selected IPv4 address");
            closeFixtureLine(f.prev, line);
        }
        else
        {
            twfRequire(! lineIsAlive(line) && ! f.est_calls && f.finish_calls == 1 && ! fixtureWorker(&f)->head,
                       "source-ip silently bypassed interface binding");
            twfReleaseObservedLine(line);
        }
        teardownFixture(&f);
    }
    g_udpconnector_test_interface_fallback = false;
}
#endif

static void testWorkerAndInstanceIsolation(void)
{
    twfSetCase("worker and connector inventories use the line owner");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);
    test_fixture_t first = {0}, second = {0};
    const char     settings[] = "{\"address\":\"127.0.0.1\",\"port\":20001}";
    createFixturePath(&first, settings);
    createFixturePath(&second, settings);
    line_t                *a  = createAndInitLineIpv4(&first, "127.0.0.1", 22001);
    line_t                *b  = createAndInitLineIpv4(&second, "127.0.0.1", 22001);
    udpconnector_lstate_t *la = lineGetState(a, first.connector);
    udpconnector_lstate_t *lb = lineGetState(b, second.connector);
    twfRequire(fixtureWorker(&first)->head == la && fixtureWorker(&second)->head == lb && ! la->next && ! lb->next &&
                   la->v4 != lb->v4 && weventGetLoop(la->v4) == env.loops[0],
               "connector instances shared a worker inventory");
    discard                tosSetCurrentWorker(1);
    line_t                *c  = createAndInitLineIpv4(&first, "127.0.0.1", 22001);
    udpconnector_lstate_t *lc = lineGetState(c, first.connector);
    twfRequire(fixtureWorker(&first)->head == lc && ! lc->next && ! fixtureWorker(&second)->head &&
                   weventGetLoop(lc->v4) == env.loops[1],
               "UDP line used a different worker's socket or idle list");
    const ww_lifecycle_context_t *ctx = wwLifecycleProcessShutdown();
    closeFixtureLine(first.prev, c);
    twfBeginWorkerQuiesce(&env.workers[1]);
    first.connector->onWorkerQuiesce(first.connector, 1, ctx);
    second.connector->onWorkerQuiesce(second.connector, 1, ctx);
    discard tosSetCurrentWorker(0);
    twfBeginWorkerQuiesce(&env.workers[0]);
    first.connector->onWorkerQuiesce(first.connector, 0, ctx);
    second.connector->onWorkerQuiesce(second.connector, 0, ctx);

    discard tosSetCurrentWorker(1);
    twfDrainWorkerDispatch(&env.workers[1]);
    first.connector->onWorkerStop(first.connector, 1, ctx);
    second.connector->onWorkerStop(second.connector, 1, ctx);
    discard tosSetCurrentWorker(0);
    twfRequire(wioIsOpened(la->v4) && wioIsOpened(lb->v4), "worker stop closed foreign sockets");
    twfDrainWorkerDispatch(&env.workers[0]);
    closeFixtureLine(first.prev, a);
    closeFixtureLine(second.prev, b);
    first.connector->onWorkerStop(first.connector, 0, ctx);
    second.connector->onWorkerStop(second.connector, 0, ctx);
    destroyFixturePath(&first);
    destroyFixturePath(&second);
    tosWorkerEnvTeardown(&env);
}

static void testSiblingClose(void)
{
    twfSetCase("Finish after losing a socket can close a live sibling on the same worker");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    line_t *a                 = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t *b                 = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    f.close_sibling           = b;
    udpconnector_lstate_t *ls = lineGetState(a, f.connector);
    wioClose(ls->v4);
    twfRequire(f.finish_calls == 1 && ! f.close_sibling, "sibling close reflected Finish");
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(b);
    teardownFixture(&f);
}

/* A middle protocol can send a datagram immediately after forwarding
 * Init. The connector has sent Est in reverse, still queued on this line. */
static void eagerInit(tunnel_t *self, line_t *line)
{
    tunnelNextUpstreamInit(self, line);
    tunnelNextUpstreamPayload(self, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
}

static void closeOnEst(tunnel_t *self, line_t *line)
{
    prevDownstreamEst(self, line);
    tunnelCloseFrom(self, line);
}

static void testReceiveBeforeEst(bool close)
{
    twfSetCase("a reply reaching the connector before queued Est must wait or cancel");
    test_fixture_t f = {0};
    twfWorkerEnvSetup(&f.env, kTestLargeBuffer, 0);
#ifdef OS_LINUX
    activitySetup();
#endif
    f.eager = tunnelCreate(NULL, 0, 0);
    twfRequire(f.eager != NULL, "failed to create eager protocol");
    f.eager->fnInitU = eagerInit;
    createFixturePath(&f, "{\"address\":\"127.0.0.1\",\"port\":20001}");
    if (close)
        f.prev->fnEstD = closeOnEst;
    wloopEnterOperation();
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    twfRequire(! f.est_calls && ls->targets->used && tunnelDispatchHasRunnableEntries(line),
               "early upload did not precede Est delivery");
    receiveFrom(&f, ls->v4, ls->targets->addr, "reply");
    twfRequire(! f.est_calls && ! f.payload_calls && ls->ingress &&
                   tunnelNotifyPending(f.connector, line, false, kNotifyDelivery),
               "incoming datagram overtook Est");
    wloopLeaveOperation(f.env.loop);
    twfRequire(f.est_calls == 1 && f.payload_calls == ! close && ! f.finish_calls,
               "Est repeated or failed to settle pending input");
    if (! close)
        tunnelCloseFrom(f.prev, line);
    twfReleaseObservedLine(line);
    teardownFixture(&f);
}

typedef enum
{
    kReplay,
    kPauseResume,
    kPause,
    kPauseArrival,
    kSocketLoss,
    kStop
} burst_case_t;

/* Stage an older handoff. Socket callbacks enter independently after
 * the earlier traversal, while the batch still delays delivery. */
static void queueReply(void *context)
{
    udpconnector_lstate_t *ls = context;
    tunnelPrevDownstreamPayload(ls->tunnel, ls->line, makeDatagram(NULL, "A"));
}

static void queueFirstReply(test_fixture_t *f, line_t *line)
{
    twfSubmitWhileBusy(NULL, f->prev, line, false, queueReply, lineGetState(line, f->connector));
    twfRequire(tunnelPayloadPending(line, false) && ! tunnelConsumerPaused(f->connector, line, false),
               "the first reply did not queue at the busy receiver");
}

static void testReceiveBurst(burst_case_t action)
{
    twfSetCase("UDP private arrivals wait behind a queued reply in order");
    test_fixture_t f;
    setupFixtureSettings(&f, packet_settings);
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    expectSend(&f, line, 0, 0, "A");
    expectSend(&f, line, 1, 3, "B");
    f.check_receive_order     = true;
    twf_adapter_yield_t yield = {0};
    if (action == kReplay)
        twfAdapterYieldStart(&yield, kTunnelDispatchQuantum);
    wloopEnterOperation();
    queueFirstReply(&f, line);
    for (unsigned i = 1; i < kBurstCount; ++i)
    {
        const char message[] = {(char) ('A' + i), '\0'};
        receiveFrom(&f, ls->v4, ls->targets[i % 2].addr, i == 1 ? "" : message);
    }
    twfRequire(! f.payload_calls && lineQueuedPayloadCount(line, false) == 1 && ls->ingress &&
                   tunnelNotifyPending(f.connector, line, false, kNotifyDelivery),
               "burst overtook a queued first delivery");
    const size_t cost = sbufGetQueueCharge(ls->ingress->first.buf) + sizeof(udp_ingress_packet_t) + sizeof(void *);
    const buffer_budget_cost_t used = bufferbudgetGetUsage(&ls->ingress->budget);
    twfRequire(used.charge == cost * (kBurstCount - 1) && used.bytes == kBurstCount - 2,
               "empty datagram or FIFO storage charged incorrectly");
    udpconnectorOnSocketRecvFrom(ls->v4, twfTrackAcquired(sbufCreate(kUdpIngressMaxCharge)));
    twfRequire(bufferbudgetGetUsage(&ls->ingress->budget).charge == used.charge,
               "over-budget empty datagram displaced retained input");
    if (action == kStop || action == kSocketLoss)
    {
        tunnelHoldDownstreamInput(f.prev, line);
        wloopLeaveOperation(f.env.loop);
        twfRequire(linePayloadParked(line, false) && ls->ingress, "shutdown lost its pending UDP burst");
        if (action == kStop)
            drainFixtureWorker(&f);
        else
            wioClose(ls->v4);
        twfRequire(! f.payload_calls, "shutdown delivered a canceled datagram");
    }
    else
    {
        f.transient_hold = action == kPauseResume;
        if (action == kPause || action == kPauseArrival)
            tunnelHoldPressure(f.prev, line, false);
        if (action == kPauseArrival)
        {
            receiveFrom(&f, ls->v4, ls->targets[0].addr, "dropped");
            twfRequire(! ls->ingress, "observed pressure retained the private backlog");
        }
        wloopLeaveOperation(f.env.loop);
        if (action == kReplay)
        {
            discard wloopProcessEvents(f.env.loop, 0);
            twfAdapterYieldFinish(&yield);
            discard wloopProcessEvents(f.env.loop, 0);
        }
        twfRequire(! ls->ingress && f.payload_calls == (action == kReplay || action == kPauseResume ? kBurstCount : 1),
                   "observed pressure discarded admitted input or replay lost data");
        if (action == kPause || action == kPauseArrival)
            tunnelReleaseDownstreamInput(f.prev, line);
        tunnelCloseFrom(f.prev, line);
    }
    twfRequire(! f.finish_calls && f.est_calls == 1, "UDP burst repeated Est or reflected Finish");
    twfReleaseObservedLine(line);
    teardownFixture(&f);
}

static void testQuiesce(bool owner_first)
{
    twfSetCase("worker quiescence disables reads and drain tolerates either order");
    test_fixture_t f;
    setupFixtureSettings(&f, mixed_settings);
    twfRequire(wloopPrepareWakeup(f.env.loop), "could not prepare worker wakeup");
    const size_t before = masterpoolGetCheckedOut(f.env.wios_master);
    line_t      *lines[2];
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
        lines[i] = createAndInitLineIpv4(&f, "127.0.0.1", 22000 + i);
    line_t                       *late        = prepareFixtureLine(&f, "127.0.0.1", 22002, false);
    const size_t                  active_wios = masterpoolGetCheckedOut(f.env.wios_master);
    const ww_lifecycle_context_t *ctx = wwLifecycleProcessShutdown();
    twfRequire(wloopRequestQuiesce(f.env.loop), "could not request shutdown");
    twfBeginWorkerQuiesce(&f.env.worker);
    f.connector->onWorkerQuiesce(f.connector, 0, ctx);
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        udpconnector_lstate_t *ls = lineGetState(lines[i], f.connector);
        twfRequire(ls->v4 && ls->v6 && ! wioGetCallBackRead(ls->v4) && ! wioGetCallBackRead(ls->v6) &&
                       ! (wioGetEvents(ls->v4) & WW_READ) && ! (wioGetEvents(ls->v6) & WW_READ),
                   "worker quiescence retained a UDP reader");
    }
    // The dispatcher refuses work before the connector can reuse its installed idle table.
    tunnelNextUpstreamInit(f.prev, late);
    twfRequire(! lineTunnelIsAttached(late, f.prev->next) && ! lineTunnelIsAttached(late, f.connector) &&
                   f.est_calls == ARRAY_SIZE(lines),
               "late Init entered the resolver or connector");
    twfRequire(localidletableGetItemCount(fixtureWorker(&f)->idle_table) == ARRAY_SIZE(lines) &&
                   masterpoolGetCheckedOut(f.env.wios_master) == active_wios,
               "late Init acquired connector resources");
    twfRequire(tunnelSubmitPayload(f.prev, lines[0], true, makeDatagram(&f, "late"), NULL, NULL) ==
                   kTunnelPayloadRefused,
               "quiescence admitted a datagram on an existing line");
    twfDrainWorkerDispatch(&f.env.worker);
    closeFixtureLine(f.prev, late);
    if (owner_first)
        for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
            tunnelCloseFrom(f.prev, lines[i]);
    f.connector->onWorkerStop(f.connector, 0, ctx);
    twfRequire(! fixtureWorker(&f)->head && ! fixtureWorker(&f)->idle_table && ! f.finish_calls &&
                   wloopNTimers(f.env.loop) == 0 && masterpoolGetCheckedOut(f.env.wios_master) == before,
               "Stop left an inventory, timer, socket or successful Finish");
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        twfRequire(lines[i]->aborting, "worker drain must abort all active UDP lines");
        twfReleaseObservedLine(lines[i]);
    }
    teardownFixture(&f);
}

#ifdef OS_LINUX
static void testInitAdmissionSettlement(void)
{
    enum
    {
        kTimerRefused,
        kTimerStop,
        kReadRefused,
        kBindRefused,
        kAdoptionRefused,
        kDescriptorLimit,
        kPortLimit
    };
    static const char *names[] = {[kTimerRefused]    = "timer refusal",
                                  [kTimerStop]       = "stop after timer creation",
                                  [kReadRefused]     = "failed read registration",
                                  [kBindRefused]     = "failed bind",
                                  [kAdoptionRefused] = "failed adoption",
                                  [kDescriptorLimit] = "UDP descriptor exhaustion",
                                  [kPortLimit]       = "UDP ephemeral port exhaustion"};
    for (unsigned stage = 0; stage < ARRAY_SIZE(names); ++stage)
    {
        twfSetCase(names[stage]);
        test_fixture_t f;
        setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
        twfRequire(wloopPrepareWakeup(f.env.loop), "failed to prepare worker wakeup");
        udpconnector_worker_t *worker   = fixtureWorker(&f);
        const bool             stopped  = stage == kTimerRefused || stage == kTimerStop;
        line_t                *existing = stopped ? NULL : createAndInitLineIpv4(&f, "127.0.0.1", 20001);
        g_idle_timer_stop     = stage == kTimerRefused ? kIdleTimerStopBeforeAdd
                                : stage == kTimerStop  ? kIdleTimerStopAfterAdd
                                                       : kIdleTimerStopNone;
        g_fail_wio_read       = stage == kReadRefused;
        udp_bind_error        = stage == kBindRefused ? EADDRNOTAVAIL : stage == kPortLimit ? EADDRINUSE : 0;
        fail_udp_socket       = stage == kDescriptorLimit;
        fail_udp_adoption     = stage == kAdoptionRefused;
        const uint32_t fds    = countOpenFileDescriptors();
        const size_t   wios   = masterpoolGetCheckedOut(f.env.wios_master);
        line_t        *failed = startFixtureLine(&f, "127.0.0.1", 20002, false);
        twfRequire(g_idle_timer_stop == kIdleTimerStopNone && ! g_fail_wio_read && ! udp_bind_error &&
                       ! fail_udp_socket && ! fail_udp_adoption,
                   "UDP Init did not reach admission checkpoint");
        twfRequire(! lineIsAlive(failed) && failed->aborting == stopped && f.est_calls == ! stopped &&
                       f.finish_calls == ! stopped && ! write_calls,
                   "refused Init did not settle the borrowed line exactly once");
        twfRequire((stage == kTimerRefused
                        ? ! worker->idle_table
                        : worker->idle_table && localidletableGetItemCount(worker->idle_table) == ! stopped) &&
                       worker->head == (existing ? lineGetState(existing, f.connector) : NULL) &&
                       countOpenFileDescriptors() == fds && masterpoolGetCheckedOut(f.env.wios_master) == wios,
                   "refused Init retained an idle item, descriptor or WIO");
        twfReleaseObservedLine(failed);
        if (existing)
            expectSend(&f, existing, 0, 0, "still active");
        drainFixtureWorker(&f);
        if (existing)
            twfReleaseObservedLine(existing);
        twfRequire(! worker->idle_table && ! worker->head && ! wloopNTimers(f.env.loop) && f.finish_calls == ! stopped,
                   "worker drain retained inventory or repeated Finish");
        teardownFixture(&f);
    }

    twfSetCase("IPv4 registration failure leaves usable IPv6 and never retries IPv4");
    test_fixture_t f;
    setupFixtureSettings(&f, mixed_settings);
    g_fail_wio_read             = true;
    line_t                *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
    twfRequire(! g_fail_wio_read && f.est_calls == 1 && ! ls->v4 && ls->v6 && ls->target_count == 1 &&
                   ls->total_weight == 3 && sockaddrPort(&ls->targets->addr) == 20002,
               "failed family survived or removed a usable family");
    expectSend(&f, line, 0, 0, "v6");
    closeFixtureLine(f.prev, line);
    teardownFixture(&f);
}

static void sendFinalPacketsAcrossStop(void *context)
{
    test_fixture_t *f    = context;
    line_t         *line = fixtureWorker(f)->head->line;
    twfRequire(wloopRequestQuiesce(f->env.loop), "failed to request stop");
    expectSend(f, line, 0, 0, "A");
    expectSend(f, line, 1, 3, "B");
}

static void testFinalPacketAdmission(void)
{
    twfSetCase("a stop request preserves sends inside the admitted callback");
    test_fixture_t f;
    setupFixtureSettings(&f, packet_settings);
    line_t *line = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    twfRequire(wloopPrepareWakeup(f.env.loop), "failed to prepare wakeup");
    const uint32_t fds = countOpenFileDescriptors();
    wloopInvokeNormalCallback(f.env.loop, sendFinalPacketsAcrossStop, &f);
    twfRequire(write_calls == 2 && activity_sends == 2 && countOpenFileDescriptors() == fds &&
                   ! wloopIsQuiescing(f.env.loop),
               "stop request interrupted a live UDP callback");
    drainFixtureWorker(&f);
    twfRequire(line->aborting && ! f.finish_calls, "stop generated a successful Finish");
    twfReleaseObservedLine(line);
    teardownFixture(&f);
}

static void testStaleClose(void)
{
    twfSetCase("an old WIO callback cannot close a new line on the reused descriptor");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModeConnection);
    twfRequire(wloopPrepareWakeup(f.env.loop), "could not prepare worker wakeup");
    line_t                *a  = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(a, f.connector);
    const int              fd = wioGetFD(ls->v4);
    const uint32_t         id = wioGetID(ls->v4);
    twfRequire(wioCloseAsync(ls->v4) == 0, "could not queue close");
    closeFixtureLine(f.prev, a);
    line_t                *b     = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    udpconnector_lstate_t *other = lineGetState(b, f.connector);
    twfRequire(wioGetFD(other->v4) == fd && wioGetID(other->v4) != id, "fixture did not reuse the descriptor");
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0 && event_queue_empty(&f.env.loop->control_events) &&
                   lineCanStartWork(b, f.connector) && ! f.finish_calls,
               "old callback reached the replacement socket");
    expectSend(&f, b, 0, 0, "new");
    expectReply(&f, b, other->v4, other->targets->addr, "new reply");
    closeFixtureLine(f.prev, b);
    teardownFixture(&f);
}

static void testTerminalWrite(bool competing_close)
{
    twfSetCase("terminal write detaches both families before the pending Finish");
    test_fixture_t f;
    setupFixtureSettings(&f, mixed_settings);
    line_t                *b     = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    line_t                *a     = createAndInitLineIpv4(&f, "127.0.0.1", 22000);
    udpconnector_lstate_t *ls    = lineGetState(a, f.connector);
    udpconnector_lstate_t *other = lineGetState(b, f.connector);
    const int              fd4 = wioGetFD(ls->v4), fd6 = wioGetFD(ls->v6);
    const size_t           wios = masterpoolGetCheckedOut(f.env.wios_master);
    wloopEnterOperation();
    udp_test_retire_send = true;
    draw_value           = competing_close ? 2 : 1;
#if WW_HAVE_SPLICE
    sbuf_t *buf = udpTestSplicePayload(f.env.pool);
#else
    sbuf_t *buf = makeDatagram(&f, "retire");
#endif
    tunnelNextUpstreamPayload(f.prev, a, buf);
    twfRequire(write_calls == 1 && ! udp_test_retire_send && ! wioExists(f.env.loop, fd4) &&
                   ! wioExists(f.env.loop, fd6) && masterpoolGetCheckedOut(f.env.wios_master) + 2 == wios &&
                   ! lineTunnelIsAttached(a, f.connector) && fixtureWorker(&f)->head == other &&
                   lineCanStartWork(b, f.connector) && ! f.finish_calls && tunnelDispatchHasRunnableEntries(a),
               "terminal write kept resources or retired another client");
    if (competing_close)
        tunnelCloseFrom(f.prev, a);
    wloopLeaveOperation(f.env.loop);
    twfRequire(f.finish_calls == ! competing_close, "terminal write lost or reflected a Finish");
    twfReleaseObservedLine(a);
    expectSend(&f, b, 1, 2, "alive");
    expectReply(&f, b, other->v6, other->targets[1].addr, "alive");
    closeFixtureLine(f.prev, b);
    teardownFixture(&f);
}
#include "udpconnector_activity.h"
#endif

int main(int argc, char **argv)
{
    GSTATE.workers_count   = 1;
    GSTATE.domain_strategy = kDsPreferIpV4;
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "failed to initialize random ports");
    frandInit();
    g_udpconnector_test_draw = draw;
#ifdef OS_LINUX
    controlled_udp_sockets = argc == 2 && stringCompare(argv[1], "--activity") == 0;
    if (controlled_udp_sockets)
    {
        testPausedConnectorReadAtDeadline();
        testConnectorActivity();
        testInitAdmissionSettlement();
        testInterfaceFallback();
        testFinalPacketAdmission();
        testStaleClose();
        testTerminalWrite(false);
        testTerminalWrite(true);
    }
#else
    discard argc;
    discard argv;
#endif
    testDomainSettings();
    testRandomPortSettings();
    testPrivateSockets(kUdpConnectorBalanceModeConnection);
    testPrivateSockets(kUdpConnectorBalanceModePacket);
    testPacketWeights();
    testSelectors();
    testNumericBounds();
    testIngressLimits();
    testFixedAndPinned();
    testMixedFamily(true);
    testMixedFamily(false);
    testFamilyRefusal();
    testWorkerAndInstanceIsolation();
    testSiblingClose();
    testReceiveBeforeEst(false);
    testReceiveBeforeEst(true);
    for (burst_case_t mode = kReplay; mode <= kStop; ++mode)
        testReceiveBurst(mode);
    testQuiesce(false);
    testQuiesce(true);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
