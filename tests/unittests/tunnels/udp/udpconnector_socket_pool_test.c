/*
 * Covers: udpconnector socket pool; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testCase1_DifferentPeersShareSocket, testCase2_SamePeerCollidesToNewSocket,
 * testCase3_DomainAndLiteralCollision, testCase4_FamilyAndScopeIsolation,
 * testCase5_HashCollisionSeamRouting, testCase6_WorkerAndConnectorPoolIsolation,
 * testCase7_ReverseOrderReplies, testCase8_UnknownPeerDropped; the driver lists the remaining cases
 * CTest: waterwall.udpconnector_socket_pool_unit
 * Organization: Collision, DNS, retirement and packet-mode cases share the socket binding table, real
 * datagram sockets and retirement observers. Sibling reentry and capacity checks depend on that shared
 * association model.
 */
/*
 * Native unit test suite for UdpConnector worker-local socket pooling.
 *
 * Exercises the worker-local socket-pool contract for ordinary Layer-4 lines,
 * including normal lines using packet balance mode.
 */

#include "UdpConnector/interface.h"
#include "UdpConnector/structure.h"
#include "fixtures/payload_gate.h"
#include "net/datagram_peer.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/protocols/adapter_feedback.h"
#include "fixtures/protocols/udp_splice_fixture.h"
#include "wloop_internal.h"

#if defined(OS_LINUX)
#include <dirent.h>

static bool       g_fail_wio_read;
static bool       g_capture_wio_write;
static const char *expected_datagrams;
static uint32_t   g_captured_wio_write_calls;
static wio_t     *g_captured_wio_write_io;
static int        g_captured_wio_write_result;

typedef enum idle_timer_stop_e
{
    kIdleTimerStopNone,
    kIdleTimerStopBeforeAdd,
    kIdleTimerStopAfterAdd,
} idle_timer_stop_e;

static idle_timer_stop_e g_idle_timer_stop;

int __real_wioRead(wio_t *io);
int __wrap_wioRead(wio_t *io);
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

static bool g_nested_retirement_send;

int __wrap_wioWriteDatagramChecked(wio_t *io, sbuf_t *buf, const sockaddr_u *peer_addr, const sockaddr_u *local)
{
    twfRequire(! g_nested_retirement_send, "closing sibling reached wioWriteDatagram (or rerouted its input)");
    if (expected_datagrams != NULL)
    {
        twfRequire(*expected_datagrams && sbufGetLength(buf) == 1 && sbufReadUI8(buf) == (uint8_t) *expected_datagrams,
                   "UDP DNS replay changed datagram order or retried a transfer");
        ++expected_datagrams;
    }
    if (g_capture_wio_write)
    {
        ++g_captured_wio_write_calls;
        g_captured_wio_write_io   = io;
    }

    const int result = __real_wioWriteDatagramChecked(io, buf, peer_addr, local);
    if (g_capture_wio_write)
        g_captured_wio_write_result = result;
    return result;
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
    kEstReplyCount   = 16,
};

typedef struct test_fixture_s
{
    twf_worker_env_t env;
    node_t            source_node;
    node_t            connector_node;
    bool              wants_peer;
    tunnel_t        *prev;
    tunnel_t        *connector;
    tunnel_chain_t  *chain;
    uint32_t         est_calls;
    uint32_t         payload_calls;
    uint32_t         finish_calls;

    line_t          *last_payload_line;
    char             last_payload_data[256];
    uint32_t         last_payload_len;
    address_context_t last_sender;
    line_t          *reentrant_close_line;
    hash_t           expiring_key;
    bool             close_reentrant_on_finish;
    bool             close_reentrant_on_est;
    bool             pause_reentrant_on_est;
    bool              resume_after_est_pause;
    bool              check_receive_order;

    void (*on_finish)(struct test_fixture_s *, line_t *);
    line_t  *retirement_lines[2];
    unsigned retirement_path;
    unsigned sibling_actions;
} test_fixture_t;

static void testQueueWrite(udpconnector_lstate_t *ls, buffer_queue_t *queue, sbuf_t *buf)
{
    twfRequire(udpconnectorQueueWrite(ls, queue, &buf), "fixture queue admission failed");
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
                const address_context_t *context =
                    weighted ? &state->destinations[0].constant_dest_addr : &state->constant_dest_addr;
                twfRequire(addresscontextIsDomain(context) && context->domain_len == strlen(address) &&
                               memcmp(context->domain, address, strlen(address)) == 0,
                           "UDP domain length was narrowed or domain bytes changed");
                if (port != NULL)
                {
                    const dynamic_value_t *selected =
                        weighted ? &state->destinations[0].dest_port_selected : &state->dest_port_selected;
                    const uint16_t port_min =
                        weighted ? state->destinations[0].random_dest_port_x : state->random_dest_port_x;
                    const uint16_t port_max =
                        weighted ? state->destinations[0].random_dest_port_y : state->random_dest_port_y;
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
    ++fixture->est_calls;
    if (fixture->pause_reentrant_on_est && l == fixture->reentrant_close_line)
    {
        tunnelHoldDownstreamInput(t, l);
        if (fixture->resume_after_est_pause)
            tunnelReleaseDownstreamInput(t, l);
    }
    if (fixture->close_reentrant_on_est && l == fixture->reentrant_close_line)
    {
        tunnelCloseFrom(t, l);
    }
}

static void prevDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    test_fixture_t *fixture = *(test_fixture_t **) tunnelGetState(t);
    twfRequire(datagramPeerTake(buf, &fixture->last_sender) == l->wants_datagram_peer,
               "unexpected UDP sender metadata presence");
    ++fixture->payload_calls;
    fixture->last_payload_line = l;
    uint32_t len               = sbufGetLength(buf);
    if (len >= sizeof(fixture->last_payload_data))
    {
        len = sizeof(fixture->last_payload_data) - 1;
    }
    memoryCopy(fixture->last_payload_data, sbufGetRawPtr(buf), len);
    fixture->last_payload_data[len] = '\0';
    fixture->last_payload_len       = len;
    if (fixture->check_receive_order)
    {
        const uint32_t i = fixture->payload_calls - 1;
        twfRequire(i < kEstReplyCount && len == 1 && fixture->last_payload_data[0] == (char) ('A' + i) &&
                       fixture->last_sender.port == 20001 + i % 2 &&
                       lineGetDestinationAddressContext(l)->port == 21001 + i,
                   "Est feedback changed datagram order, route, or sender");
    }
    lineReuseBuffer(l, buf);
}

static void prevDownstreamFinish(tunnel_t *t, line_t *l)
{
    test_fixture_t *fixture = *(test_fixture_t **) tunnelGetState(t);
    ++fixture->finish_calls;
    if (fixture->on_finish != NULL)
        fixture->on_finish(fixture, l);
    if (fixture->expiring_key != 0)
    {
        local_idle_table_t *table = udpconnectorGetLineIdleTable(tunnelGetState(fixture->connector), l);
        twfRequire(localidletableGetIdleItemByHash(table, fixture->expiring_key) == NULL,
                   "expired line was still indexed during its Finish");
    }
    if (fixture->close_reentrant_on_finish)
    {
        fixture->close_reentrant_on_finish = false;
        line_t *target                     = fixture->retirement_lines[l == fixture->retirement_lines[0] ? 1 : 0];
        twfRequire(lineIsAlive(target), "sibling must still be live when its owner finishes it");
        tunnelCloseFrom(t, target);
        twfRequire(! lineCanStartWork(target, t) && lineIsAlive(target), "sibling close ran inside Finish");
    }
}

#ifdef OS_LINUX
#include "fixtures/protocols/udp_local_socket.h"
#endif

static void setupFixtureSettings(test_fixture_t *fixture, const char *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    g_udpconnector_pool_test_force_hash_zero        = false;
    g_udpconnector_pool_test_fail_socket_map_insert = false;
    g_udpconnector_pool_test_fail_line_map_insert   = false;
#if defined(OS_LINUX)
    g_fail_wio_read            = false;
    g_capture_wio_write        = false;
    g_captured_wio_write_calls = 0;
    g_captured_wio_write_io    = NULL;
#endif
    twfWorkerEnvSetup(&fixture->env, kTestLargeBuffer, 32);

    fixture->source_node =
        (node_t) {.type = (char *) "UDP-test-owner", .required_padding_left = sizeof(datagram_peer_t)};
    fixture->prev = tunnelCreate(&fixture->source_node, sizeof(test_fixture_t *), 0);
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
    tunnelBind(fixture->prev, resolver);
    tunnelBind(resolver, fixture->connector);
    tunnel_t *path[] = {fixture->prev, resolver, fixture->connector};
    fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "fixture startup failed");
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
    twfRequire(wloopCloseNormalAdmission(fixture->env.loop), "could not close UDP admission before drain");
    wloopBeginQuiesce(fixture->env.loop);
    tunnelDispatchQuiesce(&fixture->env.worker);
    fixture->connector->onWorkerQuiesce(fixture->connector, 0, context);
    wloopQuiesceNormalWork(fixture->env.loop);
    tunnelDispatchDrain(&fixture->env.worker);
    fixture->connector->onWorkerStop(fixture->connector, 0, context);
}

static void teardownFixture(test_fixture_t *fixture)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    fixture->connector->onWorkerQuiesce(fixture->connector, 0, context);
    fixture->connector->onWorkerStop(fixture->connector, 0, context);
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    udpconnectorTunnelDestroy(fixture->connector, context);
    cJSON_Delete(fixture->connector_node.node_settings_json);
    memoryFree(fixture->connector_node.type);
    twfWorkerEnvTeardown(&fixture->env);
}

static line_t *startFixtureLine(test_fixture_t *fixture, const char *address, uint16_t port, bool pinned)
{
    line_t            *l           = twfObservedLine(fixture->prev);
    address_context_t *destination = lineGetDestinationAddressContext(l);
    twfRequire(addresscontextSetIpAddressPortProtocol(destination, address, port, IP_PROTO_UDP), "bad test address");
    addresscontextSetDestinationPinned(destination, pinned);
    l->wants_datagram_peer = fixture->wants_peer;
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

/* Scope IDs are socket keys, outside address_context_t. Isolate that map
 * contract and the multi-worker pool test with a binding-only Init. */
static void initBindingSlot(tunnel_t *t, line_t *line)
{
    twfRequire(udpconnectorLinestateInitialize(lineGetState(line, t), t, line), "binding slot initialization failed");
}

static line_t *createAndInitLineIpv6(test_fixture_t *fixture, const char *ip_str, uint16_t port, uint32_t scope_id)
{
    sockaddr_u addr = {0};
    twfRequire(sockaddrSetIpAddressPort(&addr, ip_str, port) == 0, "failed to set sockaddr");
    addr.sin6.sin6_scope_id = scope_id;
    line_t                *line = startFixtureLine(fixture, ip_str, port, false);
    udpconnector_lstate_t *ls   = lineGetState(line, fixture->connector);
    twfRequire(udpconnectorAcquireBinding(fixture->connector, line, ls, &addr) != NULL, "failed to acquire binding");
    return line;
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

#if defined(OS_LINUX)
static void testInitAdmissionSettlement(void)
{
    for (unsigned stage = 0; stage < 4; ++stage)
    {
        static const char *const names[] = {
            "UDP Init refuses with an existing table and binding",
            "UDP Init settles first idle timer refusal",
            "UDP Init retains an admitted idle table after binding refusal",
            "UDP Init settles read registration failure after publishing its idle item"};
        twfSetCase(names[stage]);
        test_fixture_t fixture;
        setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);
        twfRequire(wloopPrepareWakeup(fixture.env.loop), "failed to prepare UDP fixture wakeup");

        tunnel_t                   *resolver = udpconnectorTunnelGetEntryTunnel(fixture.connector);
        udpconnector_tstate_t      *ts   = tunnelGetState(fixture.connector);
        udpconnector_worker_pool_t *pool = &ts->worker_pools[0];
        line_t             *existing     = stage == 0 ? startFixtureLine(&fixture, "127.0.0.1", 20001, false) : NULL;
        local_idle_table_t *old_table    = pool->idle_table;
        if (existing != NULL)
        {
            twfRequire(lineIsAlive(existing) && old_table != NULL && pool->active_bindings_count == 1 &&
                           fixture.est_calls == 1,
                       "existing-table fixture did not establish its first borrowed line");
            // Close the connector's pool before the worker. A quiesced
            // dispatcher would reject Init without reaching this check.
            udpconnectorTunnelOnWorkerQuiesce(fixture.connector, 0, wwLifecycleOwnedChildStop());
        }
        g_idle_timer_stop   = stage == 1   ? kIdleTimerStopBeforeAdd
                              : stage == 2 ? kIdleTimerStopAfterAdd
                                           : kIdleTimerStopNone;
        g_fail_wio_read     = stage == 3;
        const uint32_t fds  = countOpenFileDescriptors();
        line_t        *line = startFixtureLine(&fixture, "127.0.0.1", 20002, false);
        twfRequire(g_idle_timer_stop == kIdleTimerStopNone && ! g_fail_wio_read,
                   "UDP Init did not reach its admission checkpoint");
        const bool stopped = stage == 1 || stage == 2;
        twfRequire(! lineIsAlive(line) && line->aborting == stopped && fixture.finish_calls == ! stopped &&
                       twfLineRefCount(line) == 1,
                   "refused UDP Init did not settle the exact borrowed line once");
        twfRequireLineStateZeroed(line, fixture.connector, "UDP Init refusal retained connector state");
        twfRequireLineStateZeroed(line, resolver, "UDP Init refusal retained resolver state");
        twfRequire(
            fixture.est_calls == (stage == 0 ? 1U : 0U) &&
                (stage < 2 ? pool->idle_table == old_table : pool->idle_table != NULL) &&
                (pool->idle_table == NULL || localidletableGetItemCount(pool->idle_table) == (existing != NULL)) &&
                pool->next_line_idle_id == (stage == 1 ? 0U : 1U) &&
                pool->active_bindings_count == (existing != NULL) && pool->v4_sockets_count == (existing != NULL) &&
                pool->v6_sockets_count == 0 && countOpenFileDescriptors() == fds,
            "refused UDP Init left an unexpected idle ID, table item, binding or fd");
        twfReleaseObservedLine(line);

        drainFixtureWorker(&fixture);
        if (existing != NULL)
        {
            twfRequire(! lineIsAlive(existing) && existing->aborting, "UDP Stop omitted the established line");
            twfReleaseObservedLine(existing);
        }
        twfRequire(pool->idle_table == NULL && pool->active_bindings_count == 0 && pool->next_line_idle_id == 0 &&
                       wloopNTimers(fixture.env.loop) == 0 && fixture.finish_calls == ! stopped &&
                       masterpoolGetCheckedOut(fixture.chain->masterpool_line_pool) == 0,
                   "UDP Stop retained an inventory or repeated Finish");
        teardownFixture(&fixture);
    }
}

typedef struct packet_admission_case_s
{
    test_fixture_t *fixture;
    line_t         *line;
} packet_admission_case_t;

static void sendFinalPacketsAcrossStop(void *context)
{
    const packet_admission_case_t *test    = context;
    test_fixture_t                *fixture = test->fixture;
    line_t                        *line    = test->line;
    twfRequire(wloopCloseNormalAdmission(fixture->env.loop), "failed to close packet binding admission");
    tunnelNextUpstreamPayload(fixture->prev, line, makeDatagram(fixture, "existing binding"));
    addresscontextSetPort(lineGetDestinationAddressContext(line), 20002);
    tunnelNextUpstreamPayload(fixture->prev, line, makeDatagram(fixture, "no binding yet"));
}

static void testFinalPacketBindingAdmission(void)
{
    twfSetCase("UDP final admitted packet callback finishes existing and new peer sends");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t *line = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_tstate_t *ts       = tunnelGetState(fixture.connector);
    udpconnector_lstate_t *ls       = lineGetState(line, fixture.connector);
    udpconnector_binding_t *initial = ls->bindings_head;
    twfRequire(wloopPrepareWakeup(fixture.env.loop), "failed to prepare packet admission wakeup");
    const uint32_t          fds  = countOpenFileDescriptors();
    packet_admission_case_t test = {.fixture = &fixture, .line = line};
    g_capture_wio_write          = true;
    wloopInvokeNormalCallback(fixture.env.loop, sendFinalPacketsAcrossStop, &test);
    g_capture_wio_write = false;
    twfRequire(g_captured_wio_write_calls == 2 && g_captured_wio_write_result == sizeof("no binding yet") - 1 &&
                   g_captured_wio_write_io == initial->socket->io && ls->bindings_count == 2 &&
                   ts->worker_pools[0].active_bindings_count == 2 && countOpenFileDescriptors() == fds &&
                   ! wloopIsQuiescing(fixture.env.loop),
               "stop request revoked part of the final packet callback");
    drainFixtureWorker(&fixture);
    twfRequire(! lineIsAlive(line) && line->aborting && ! fixture.finish_calls &&
                   ts->worker_pools[0].idle_table == NULL,
               "UDP Stop omitted the packet-balanced borrowed line");
    twfReleaseObservedLine(line);
    teardownFixture(&fixture);
}
#endif

// Case 1: Two fixed normal lines to different IPv4 peers on one worker acquire the same WIO/local source port.
static void testCase1_DifferentPeersShareSocket(void)
{
    twfSetCase("Case 1: Two fixed normal lines to different IPv4 peers share socket");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->fixed_binding != NULL && ls2->fixed_binding != NULL, "fixed bindings must be set");
    twfRequire(ls1->fixed_binding->socket == ls2->fixed_binding->socket, "sockets must be shared");
    twfRequireEqualU32(ls1->fixed_binding->socket->active_bindings_count, 2, "socket must have 2 active bindings");
    twfRequireEqualU32(sockaddrPort(wioGetLocaladdrU(ls1->fixed_binding->socket->io)),
                       sockaddrPort(wioGetLocaladdrU(ls2->fixed_binding->socket->io)),
                       "source ports must match");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);

    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);
    l1                                = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    fixture.reentrant_close_line      = l1;
    fixture.close_reentrant_on_est    = true;
    udpconnector_lstate_t *est_ls     = lineGetState(l1, fixture.connector);
    // Exercise the receive-time Est fallback independently of normal Init.
    est_ls->established               = false;
    fixture.est_calls                 = 0;
    wio_t                 *io         = est_ls->fixed_binding->socket->io;
    sockaddr_u             est_source = {0};
    sockaddrSetIpAddressPort(&est_source, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &est_source.sa, sockaddrLen(&est_source));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "close_during_est"));
    twfRequire(! lineIsAlive(l1), "re-entrant Est close left the owner line logically alive");
    twfReleaseObservedLine(l1);

    teardownFixture(&fixture);

    twfSetCase("UdpConnector preserves Pause received during fallback Est");
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);
    l1                             = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    fixture.reentrant_close_line   = l1;
    fixture.pause_reentrant_on_est = true;
    est_ls                         = lineGetState(l1, fixture.connector);
    est_ls->established            = false;
    fixture.est_calls              = 0;
    io                             = est_ls->fixed_binding->socket->io;
    wioSetPeerAddr(io, &est_source.sa, sockaddrLen(&est_source));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "pause_during_est"));
    twfRequire(est_ls->established && tunnelConsumerPaused(fixture.connector, l1, false),
               "fallback Est did not retain Pause");
    twfRequireEqualU32(fixture.est_calls, 1, "fallback Est was not delivered exactly once");
    twfRequireEqualU32(fixture.payload_calls, 0, "fallback Est Pause was followed by Payload");
    twfRequireNoLeakedBuffers();

    tunnelReleaseDownstreamInput(fixture.prev, l1);
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "after_resume"));
    twfRequireEqualU32(fixture.est_calls, 1, "Resume repeated Est");
    twfRequireEqualU32(fixture.payload_calls, 1, "Resume failed to restore datagram delivery");
    twfRequire(strcmp(fixture.last_payload_data, "after_resume") == 0, "Resume delivered the wrong datagram");
    closeFixtureLine(fixture.prev, l1);
    teardownFixture(&fixture);
}

typedef enum
{
    kEstDeliver,
    kEstFinish,
    kEstPause,
    kEstPauseResume,
    kEstSocketLoss,
    kEstQuiesce
} receive_est_case_t;

static void receiveBeforeEstFeedback(wevent_t *event)
{
    test_fixture_t        *fixture = weventGetUserdata(event);
    line_t                *line    = fixture->reentrant_close_line;
    udpconnector_lstate_t *ls      = lineGetState(line, fixture->connector);
    wio_t                 *io      = ls->bindings_head->socket->io;
    /* Alternate the two senders while the first datagram's feedback is
     * armed. Ring growth must preserve each datagram's own route. */
    for (unsigned i = 0; i < kEstReplyCount; ++i)
    {
        sockaddr_u from;
        const char message[] = {(char) ('A' + i), '\0'};
        twfRequire(sockaddrSetIpAddressPort(&from, "127.0.0.1", 20001 + i % 2) == 0, "prepare datagram source");
        wioSetPeerAddr(io, &from.sa, sockaddrLen(&from));
        addresscontextSetPort(lineGetDestinationAddressContext(line), 21001 + i);
        wioHandleRead(io, makeDatagram(fixture, message));
    }
    // Even an empty datagram consumes retained allocation charge.
    wioHandleRead(io, twfTrackAcquired(sbufCreateWithPadding(8U << 20, 32)));
    addresscontextSetPort(lineGetDestinationAddressContext(line), 22000);
    const bool paused = fixture->pause_reentrant_on_est && ! fixture->resume_after_est_pause;
    twfRequire(lineIsAlive(line) && ! fixture->payload_calls && fixture->est_calls == 1 &&
                   tunnelConsumerPaused(fixture->connector, line, false) == paused &&
                   (paused ? ls->ingress == NULL
                           : ls->ingress && tunnelNotifyPending(fixture->connector, line, false, kNotifyDelivery)),
               "UDP receive overlooked the current Est hold or escaped before delivery");
    if (event->privdata != NULL)
        wioClose(io);
}

static void testReceiveEstFeedback(receive_est_case_t mode, bool yield_first)
{
    twfSetCase("UdpConnector preserves order and ownership through Est feedback");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    fixture.wants_peer          = true;
    line_t                *line = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls   = lineGetState(line, fixture.connector);
    sockaddr_u             other;
    twfRequire(sockaddrSetIpAddressPort(&other, "127.0.0.1", 20002) == 0 &&
                   udpconnectorAcquireBinding(fixture.connector, line, ls, &other) != NULL,
               "failed to add the second Est reply binding");
    ls->established                = false;
    fixture.est_calls              = 0;
    fixture.reentrant_close_line   = line;
    fixture.close_reentrant_on_est = mode == kEstFinish;
    fixture.pause_reentrant_on_est = mode == kEstPause || mode == kEstPauseResume;
    fixture.resume_after_est_pause = mode == kEstPauseResume;
    fixture.check_receive_order    = true;
    const bool parked              = mode == kEstDeliver && yield_first;
    twf_payload_gate_t gate                = {0};
    if (parked || mode == kEstQuiesce)
        twfParkPayload(&gate, fixture.prev, line, false);
    twf_adapter_yield_t test       = {0};
    if (yield_first)
        twfAdapterYieldStart(&test, kTunnelDispatchQuantum);
    wevent_t event = {
        .cb = receiveBeforeEstFeedback, .userdata = &fixture, .privdata = mode == kEstSocketLoss ? &fixture : NULL};
    twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "UDP receive callback failed to dispatch");
    if (yield_first)
    {
        twfAdapterYieldFinish(&test);
        if (mode == kEstFinish)
            twfRequire(lineRunnableEventCount(line) != 0 && fixture.payload_calls == 0,
                       "pending Est feedback was overtaken across the yield");
        if (mode == kEstQuiesce)
        {
            twfRequire(wloopCloseNormalAdmission(fixture.env.loop), "UDP admission closed before Stop");
            wloopBeginQuiesce(fixture.env.loop);
            tunnelDispatchQuiesce(&fixture.env.worker);
            twfRequire(ls->ingress != NULL && ! tunnelNotifyPending(fixture.connector, line, false, kNotifyDelivery),
                       "quiescence left receive service armed or lost the owned datagrams");
            fixture.connector->onWorkerQuiesce(fixture.connector, 0, wwLifecycleProcessShutdown());
            wloopQuiesceNormalWork(fixture.env.loop);
            tunnelDispatchDrain(&fixture.env.worker);
        }
        else
            discard wloopProcessEvents(fixture.env.loop, 0);
    }
    if (parked)
    {
        twfRequire(tunnelPayloadPending(line, false) && ! tunnelDispatchHasRunnableEntries(line) &&
                       ls->ingress != NULL && fixture.payload_calls == 0,
                   "the second UDP reply overtook a parked first reply");
        twfReleasePayload(&gate);
    }
    twfRequireEqualU32(fixture.payload_calls,
                       (mode == kEstDeliver || mode == kEstPauseResume) ? kEstReplyCount : 0,
                       "incorrect UDP startup delivery count");
    if (mode == kEstFinish || mode == kEstSocketLoss || mode == kEstQuiesce)
    {
        twfRequire(! lineIsAlive(line) && fixture.finish_calls == (mode == kEstSocketLoss),
                   "UDP startup did not retire exactly once");
        twfReleaseObservedLine(line);
    }
    else
    {
        twfRequire(tunnelConsumerPaused(fixture.connector, line, false) == (mode == kEstPause) && ls->ingress == NULL &&
                       lineGetDestinationAddressContext(line)->port == 22000,
                   "UDP startup lost pressure, retained a datagram, or corrupted the live route");
        closeFixtureLine(fixture.prev, line);
    }
    twfRequireNoLeakedBuffers();
    teardownFixture(&fixture);
}

// Case 2: Two fixed normal lines to the same exact peer acquire different WIOs/local source ports.
static void testCase2_SamePeerCollidesToNewSocket(void)
{
    twfSetCase("Case 2: Two fixed normal lines to the same peer acquire distinct sockets");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->fixed_binding->socket != ls2->fixed_binding->socket, "sockets must be distinct");
    twfRequire(sockaddrPort(wioGetLocaladdrU(ls1->fixed_binding->socket->io)) !=
                   sockaddrPort(wioGetLocaladdrU(ls2->fixed_binding->socket->io)),
               "source ports must differ");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 3: A domain and a literal address resolving to the same peer collide after resolution.
static void testCase3_DomainAndLiteralCollision(void)
{
    twfSetCase("Case 3: Domain and literal resolving to same peer collide");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->fixed_binding->socket != ls2->fixed_binding->socket,
               "same resolved peer must collide to different sockets");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 4: IPv4 and IPv6 never share a socket; IPv6 scope participates in equality.
static void testCase4_FamilyAndScopeIsolation(void)
{
    twfSetCase("Case 4: IPv4 and IPv6 never share; IPv6 scope participates in equality");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l_v4     = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    fixture.connector->fnInitU = initBindingSlot;
    line_t *l_v6_s0  = createAndInitLineIpv6(&fixture, "::1", 20001, 0);
    line_t *l_v6_s1  = createAndInitLineIpv6(&fixture, "::1", 20001, 1);
    line_t *l_v6_s0b = createAndInitLineIpv6(&fixture, "::1", 20001, 0);

    udpconnector_lstate_t *ls_v4     = lineGetState(l_v4, fixture.connector);
    udpconnector_lstate_t *ls_v6_s0  = lineGetState(l_v6_s0, fixture.connector);
    udpconnector_lstate_t *ls_v6_s1  = lineGetState(l_v6_s1, fixture.connector);
    udpconnector_lstate_t *ls_v6_s0b = lineGetState(l_v6_s0b, fixture.connector);

    twfRequire(ls_v4->fixed_binding->socket != ls_v6_s0->fixed_binding->socket, "v4 and v6 cannot share socket");
    twfRequire(ls_v6_s0->fixed_binding->socket == ls_v6_s1->fixed_binding->socket,
               "v6 scope 0 and scope 1 are different peers and can share v6 socket");
    twfRequire(ls_v6_s0->fixed_binding->socket != ls_v6_s0b->fixed_binding->socket,
               "two v6 lines with same scope 0 must collide to different sockets");

    closeFixtureLine(fixture.prev, l_v4);
    closeFixtureLine(fixture.prev, l_v6_s0);
    closeFixtureLine(fixture.prev, l_v6_s1);
    closeFixtureLine(fixture.prev, l_v6_s0b);

    teardownFixture(&fixture);
}

// Case 5: Two distinct full keys that the test hash seam forces into the same hash bucket remain distinct and route
// correctly.
static void testCase5_HashCollisionSeamRouting(void)
{
    twfSetCase("Case 5: Forced hash bucket collision routes correctly");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    g_udpconnector_pool_test_force_hash_zero = true;

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->fixed_binding->socket == ls2->fixed_binding->socket, "lines must share socket");

    // Inject datagram from peer 2
    wio_t     *io  = ls1->fixed_binding->socket->io;
    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    sbuf_t *buf2 = makeDatagram(&fixture, "reply_2");
    udpconnectorOnSocketRecvFrom(io, buf2);

    twfRequireEqualU32(fixture.payload_calls, 1, "payload must be delivered");
    twfRequire(fixture.last_payload_line == l2, "reply from peer 2 must reach line 2");

    // Inject datagram from peer 1
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    sbuf_t *buf1 = makeDatagram(&fixture, "reply_1");
    udpconnectorOnSocketRecvFrom(io, buf1);

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    g_udpconnector_pool_test_force_hash_zero = false;

    teardownFixture(&fixture);
}

// Case 6: Identical peers on different workers use different worker-local pools, and two UdpConnector instances use
// distinct pools.
static void testCase6_WorkerAndConnectorPoolIsolation(void)
{
    twfSetCase("Case 6: Multi-worker and multi-connector pool isolation");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);

    tunnel_t *c1 = tunnelCreate(NULL, sizeof(udpconnector_tstate_t), sizeof(udpconnector_lstate_t));
    tunnel_t *c2 = tunnelCreate(NULL, sizeof(udpconnector_tstate_t), sizeof(udpconnector_lstate_t));
    twfRequire(c1 != NULL && c2 != NULL, "failed to create isolation-test connectors");
    udpconnector_tstate_t *ts1 = tunnelGetState(c1);
    udpconnector_tstate_t *ts2 = tunnelGetState(c2);
    ts1->balance_mode          = kUdpConnectorBalanceModeConnection;
    ts2->balance_mode          = kUdpConnectorBalanceModeConnection;
    ts1->fwmark                = -1;
    ts2->fwmark                = -1;
    ts1->send_buffer_size      = 0;
    ts1->recv_buffer_size      = 0;
    ts2->send_buffer_size      = 65536;
    ts2->recv_buffer_size      = 65536;
    ts1->worker_pools          = memoryAllocateZero(sizeof(*ts1->worker_pools) * getWorkersCount());
    ts2->worker_pools          = memoryAllocateZero(sizeof(*ts2->worker_pools) * getWorkersCount());
    twfRequire(ts1->worker_pools != NULL && ts2->worker_pools != NULL, "failed to allocate connector pools");
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        ts1->worker_pools[wid].wid = wid;
        ts2->worker_pools[wid].wid = wid;
    }

    twf_trace_t trace       = {0};
    tunnel_t   *first       = twfCreatePrevTunnel(&trace);
    tunnel_t   *second      = twfCreatePrevTunnel(&trace);
    node_t      source_node = {.type = (char *) "UDP-test-owner", .required_padding_left = sizeof(datagram_peer_t)};
    first->node             = &source_node;
    c1->fnInitU = c2->fnInitU = initBindingSlot;
    c1->onLineCleanup = c2->onLineCleanup = udpconnectorLinestateDestroy;
    c1->onProtocolProgress = c2->onProtocolProgress = udpconnectorProgress;
    tunnelBind(first, c1);
    tunnelBind(second, c2);
    tunnel_t       *path[] = {first, c1, second, c2};
    tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, 2);

    sockaddr_u peer_a = {0};
    sockaddr_u peer_b = {0};
    twfRequire(sockaddrSetIpAddressPort(&peer_a, "127.0.0.1", 20001) == 0, "failed to prepare peer A");
    twfRequire(sockaddrSetIpAddressPort(&peer_b, "127.0.0.1", 20002) == 0, "failed to prepare peer B");

    line_t *c1_w0_line = twfObservedLine(first);
    addresscontextFromSockAddrWithProtocol(lineGetDestinationAddressContext(c1_w0_line), &peer_a, IP_PROTO_UDP);
    tunnelNextUpstreamInit(first, c1_w0_line);
    udpconnector_lstate_t *c1_w0_ls = lineGetState(c1_w0_line, c1);
    udpconnector_binding_t *c1_w0_binding = udpconnectorAcquireBinding(c1, c1_w0_line, c1_w0_ls, &peer_a);
    twfRequire(c1_w0_binding != NULL, "failed to acquire connector 1 worker 0 binding");

    line_t *c2_w0_line = twfObservedLine(second);
    addresscontextFromSockAddrWithProtocol(lineGetDestinationAddressContext(c2_w0_line), &peer_b, IP_PROTO_UDP);
    tunnelNextUpstreamInit(second, c2_w0_line);
    udpconnector_lstate_t *c2_w0_ls = lineGetState(c2_w0_line, c2);
    udpconnector_binding_t *c2_w0_binding = udpconnectorAcquireBinding(c2, c2_w0_line, c2_w0_ls, &peer_b);
    twfRequire(c2_w0_binding != NULL, "failed to acquire connector 2 worker 0 binding");

    discard tosSetCurrentWorker(1);
    line_t *c1_w1_line = twfObservedLine(first);
    addresscontextFromSockAddrWithProtocol(lineGetDestinationAddressContext(c1_w1_line), &peer_a, IP_PROTO_UDP);
    tunnelNextUpstreamInit(first, c1_w1_line);
    udpconnector_lstate_t *c1_w1_ls = lineGetState(c1_w1_line, c1);
    udpconnector_binding_t *c1_w1_binding = udpconnectorAcquireBinding(c1, c1_w1_line, c1_w1_ls, &peer_a);
    twfRequire(c1_w1_binding != NULL, "failed to acquire connector 1 worker 1 binding");

    twfRequire(c1_w0_binding->socket != c1_w1_binding->socket,
               "identical peers on different workers must use different sockets");
    twfRequire(c1_w0_binding->socket != c2_w0_binding->socket,
               "different connector instances on one worker must not share a socket");
    twfRequire(c1_w0_binding->socket->worker_pool == &ts1->worker_pools[0] &&
                   c1_w1_binding->socket->worker_pool == &ts1->worker_pools[1] &&
                   c2_w0_binding->socket->worker_pool == &ts2->worker_pools[0],
               "bindings must select the owning connector's exact worker pool");
    twfRequire(c1_w0_binding->socket->tunnel == c1 && c1_w1_binding->socket->tunnel == c1 &&
                   c2_w0_binding->socket->tunnel == c2,
               "pool sockets must retain their connector instance and socket settings");
    twfRequire(c1_w0_binding->socket->io != c1_w1_binding->socket->io &&
                   c1_w0_binding->socket->io != c2_w0_binding->socket->io,
               "worker and connector isolation must extend to WIO ownership");

    closeFixtureLine(first, c1_w1_line);

    discard tosSetCurrentWorker(0);
    closeFixtureLine(first, c1_w0_line);
    closeFixtureLine(second, c2_w0_line);

    twfRequireEqualU32(
        udpconnectorTestGetSocketCount(c1, 0, AF_INET), 0, "connector 1 worker 0 socket must be reclaimed");
    twfRequireEqualU32(
        udpconnectorTestGetSocketCount(c1, 1, AF_INET), 0, "connector 1 worker 1 socket must be reclaimed");
    twfRequireEqualU32(
        udpconnectorTestGetSocketCount(c2, 0, AF_INET), 0, "connector 2 worker 0 socket must be reclaimed");

    twfChainDestroy(chain);
    tunnelDestroy(first);
    tunnelDestroy(second);
    memoryFree(ts1->worker_pools);
    memoryFree(ts2->worker_pools);
    tunnelDestroy(c1);
    tunnelDestroy(c2);
    tosWorkerEnvTeardown(&env);
}

// Case 7: Replies from two peers in reverse order reach the exact mapped lines.
static void testCase7_ReverseOrderReplies(void)
{
    twfSetCase("Case 7: Replies from two peers in reverse order reach exact lines");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    wio_t                 *io  = ls1->fixed_binding->socket->io;

    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "resp2"));

    twfRequireEqualU32(fixture.payload_calls, 1, "payload 1 delivered");
    twfRequire(fixture.last_payload_line == l2, "must route to l2");

    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "resp1"));

    twfRequireEqualU32(fixture.payload_calls, 2, "payload 2 delivered");
    twfRequire(fixture.last_payload_line == l1, "must route to l1");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 8: An unknown peer on a shared socket is dropped and its buffer recycled.
static void testCase8_UnknownPeerDropped(void)
{
    twfSetCase("Case 8: Unknown peer on shared socket dropped and recycled");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    wio_t                 *io  = ls1->fixed_binding->socket->io;

    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 29999);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "unknown"));

    twfRequireEqualU32(fixture.payload_calls, 0, "unknown peer must produce 0 payload calls");

    closeFixtureLine(fixture.prev, l1);

    teardownFixture(&fixture);
}

// Case 9: Pausing line A drops only A's replies; line B sharing the socket continues, and Resume restores A.
static void testCase9_LinePauseAndResume(void)
{
    twfSetCase("Case 9: Pausing line A drops only A's replies; B continues; Resume restores A");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    tunnelHoldDownstreamInput(fixture.prev, l1);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    wio_t                 *io  = ls1->fixed_binding->socket->io;

    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "paused_a"));
    twfRequireEqualU32(fixture.payload_calls, 0, "paused line A must drop reply");

    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "active_b"));
    twfRequireEqualU32(fixture.payload_calls, 1, "active line B must receive reply");
    twfRequire(fixture.last_payload_line == l2, "payload must be for line B");

    tunnelReleaseDownstreamInput(fixture.prev, l1);

    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "resumed_a"));
    twfRequireEqualU32(fixture.payload_calls, 2, "resumed line A must receive reply");
    twfRequire(fixture.last_payload_line == l1, "payload must be for line A");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 10: Finishing line A removes its idle item/map entry and marks the socket draining; line B remains usable.
static void testCase10_FinishLineAMarksDraining(void)
{
    twfSetCase("Case 10: Finishing line A marks socket draining; line B remains usable");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t      *ls2  = lineGetState(l2, fixture.connector);
    udpconnector_pool_socket_t *sock = ls2->fixed_binding->socket;

    twfRequire(sock->state == kUdpConnectorPoolSocketAccepting, "socket must be accepting initially");

    closeFixtureLine(fixture.prev, l1);

    twfRequire(sock->state == kUdpConnectorPoolSocketDraining, "socket must become draining after line A detach");
    twfRequireEqualU32(sock->active_bindings_count, 1, "active bindings count must be 1");

    wio_t     *io  = sock->io;
    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "for_b"));
    twfRequireEqualU32(fixture.payload_calls, 1, "line B must receive reply on draining socket");
#if defined(OS_LINUX)
    g_capture_wio_write = true;
    tunnelNextUpstreamPayload(fixture.prev, l2, makeDatagram(&fixture, "draining send"));
    g_capture_wio_write = false;
    twfRequireEqualU32(g_captured_wio_write_calls, 1, "Draining must admit an existing binding's send");
    twfRequire(g_captured_wio_write_io == io && g_captured_wio_write_result == 13,
               "Draining must preserve the real datagram send");
#endif

    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 11: A new line C cannot join that draining socket, including when it targets A's former peer.
static void testCase11_NewCannotJoinDrainingSocket(void)
{
    twfSetCase("Case 11: New line C cannot join draining socket");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t      *ls2   = lineGetState(l2, fixture.connector);
    udpconnector_pool_socket_t *sock1 = ls2->fixed_binding->socket;

    closeFixtureLine(fixture.prev, l1);

    twfRequire(sock1->state == kUdpConnectorPoolSocketDraining, "socket must be draining");

    line_t                     *l3    = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t      *ls3   = lineGetState(l3, fixture.connector);
    udpconnector_pool_socket_t *sock3 = ls3->fixed_binding->socket;

    twfRequire(sock3 != sock1, "line C must not join draining socket");
    twfRequire(sock3->state == kUdpConnectorPoolSocketAccepting, "new socket must be accepting");

    closeFixtureLine(fixture.prev, l2);
    closeFixtureLine(fixture.prev, l3);

    teardownFixture(&fixture);
}

// Case 12: A delayed datagram from A's peer to the still-open draining socket is dropped and cannot reach C.
static void testCase12_DelayedDatagramToDrainingSocketDropped(void)
{
    twfSetCase("Case 12: Delayed datagram to draining socket dropped");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t      *ls2   = lineGetState(l2, fixture.connector);
    udpconnector_pool_socket_t *sock1 = ls2->fixed_binding->socket;

    closeFixtureLine(fixture.prev, l1);

    line_t *l3 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);

    wio_t     *io1 = sock1->io;
    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io1, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io1, makeDatagram(&fixture, "stale_reply_for_a"));

    twfRequireEqualU32(fixture.payload_calls, 0, "delayed reply to draining socket must be dropped");

    closeFixtureLine(fixture.prev, l2);
    closeFixtureLine(fixture.prev, l3);

    teardownFixture(&fixture);
}

// Case 13: Finishing the last binding closes/reclaims the draining socket once.
static void testCase13_FinishLastBindingReclaimsSocket(void)
{
    twfSetCase("Case 13: Finishing last binding reclaims draining socket");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_tstate_t      *ts          = tunnelGetState(fixture.connector);
    udpconnector_worker_pool_t *worker_pool = &ts->worker_pools[0];

    closeFixtureLine(fixture.prev, l1);
    twfRequire(worker_pool->v4_sockets != NULL, "socket must still exist while l2 is alive");

    closeFixtureLine(fixture.prev, l2);
    twfRequire(worker_pool->v4_sockets == NULL, "socket must be retired after last binding closes");

    teardownFixture(&fixture);
}

// Case 14: Independent idle deadlines expire A and B separately and retire socket after last binding.
static void testCase14_IdleDeadlinesExpireSeparately(void)
{
    twfSetCase("Case 14: Independent idle deadlines expire A and B separately");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    udpconnector_tstate_t *ts    = tunnelGetState(fixture.connector);
    local_idle_table_t    *table = udpconnectorTryEnsureWorkerIdleTable(&ts->worker_pools[0]);
    localidletableTestSetNowMS(table, 100);
    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    localidletableTestSetNowMS(table, 200);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);
    fixture.expiring_key       = ls1->idle_handle->hash;
    localidletableTestSetNowMS(table, localidletableTestGetDeadline(ls1->idle_handle));
    localidletableTestRunExpiry(table);
    twfRequire(fixture.finish_calls == 1 && ! lineIsAlive(l1) && lineIsAlive(l2),
               "first expiry must close only its own line");

    fixture.expiring_key = ls2->idle_handle->hash;
    localidletableTestSetNowMS(table, localidletableTestGetDeadline(ls2->idle_handle));
    localidletableTestRunExpiry(table);
    twfRequire(fixture.finish_calls == 2 && ! lineIsAlive(l2), "second expiry must close its own line");
    twfReleaseObservedLine(l1);
    twfReleaseObservedLine(l2);

    udpconnector_worker_pool_t *worker_pool = &ts->worker_pools[0];
    twfRequire(worker_pool->v4_sockets == NULL, "socket must be retired after all idle expires");

    teardownFixture(&fixture);
}

// Case 15: An owner handling the first Finish can close the still-live sibling first.
static void testCase15_UnexpectedSocketCloseReentrancy(void)
{
    twfSetCase("Case 15: Unexpected WIO close finishes bound lines under re-entrant callbacks");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    wio_t                 *io  = ls1->fixed_binding->socket->io;

    fixture.retirement_lines[0]       = l1;
    fixture.retirement_lines[1]       = l2;
    fixture.close_reentrant_on_finish = true;

    wioClose(io);

    twfRequireEqualU32(fixture.finish_calls, 1, "sibling's own Finish must cancel its pending notification");
    twfRequire(! lineIsAlive(l1) && ! lineIsAlive(l2), "both line owners must complete their close");
    twfReleaseObservedLine(l1);
    twfReleaseObservedLine(l2);

    teardownFixture(&fixture);
}

// Case 17: Two packet-balanced normal lines using distinct peers join the same worker socket.
static void testCase17_PacketModeNormalLinesShareSocket(void)
{
    twfSetCase("Case 17: Two packet-balanced normal lines share worker socket");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->bindings_head->socket == ls2->bindings_head->socket, "packet mode normal lines must share socket");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 18: One packet-balanced normal line acquires/reuses several peer bindings.
static void testCase18_MultiPeerPacketModeLineAcquisitionAndReplies(void)
{
    twfSetCase("Case 18: Multi-peer packet-mode line acquires bindings and receives replies");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);

    sockaddr_u addr2 = {0};
    sockaddrSetIpAddressPort(&addr2, "127.0.0.1", 20002);
    udpconnector_binding_t *b2 = udpconnectorAcquireBinding(fixture.connector, l, ls, &addr2);
    twfRequire(b2 != NULL, "must acquire binding 2");
    twfRequireEqualU32(ls->bindings_count, 2, "line must have 2 bindings");

    wio_t     *io  = b2->socket->io;
    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "reply_p2"));
    twfRequireEqualU32(fixture.payload_calls, 1, "reply 2 delivered");

    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "reply_p1"));
    twfRequireEqualU32(fixture.payload_calls, 2, "reply 1 delivered");

    closeFixtureLine(fixture.prev, l);

    teardownFixture(&fixture);
}

// Case 19: Two packet-balanced lines overlapping on one peer cannot register on same socket.
static void testCase19_PacketModeLinesOverlappingPeerCollision(void)
{
    twfSetCase("Case 19: Packet-mode lines overlapping on one peer create distinct sockets");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *l2 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);

    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    udpconnector_lstate_t *ls2 = lineGetState(l2, fixture.connector);

    twfRequire(ls1->bindings_head->socket == ls2->bindings_head->socket, "l1 and l2 share socket initially");

    sockaddr_u addr1 = {0};
    sockaddrSetIpAddressPort(&addr1, "127.0.0.1", 20001);
    udpconnector_binding_t *b2_p1 = udpconnectorAcquireBinding(fixture.connector, l2, ls2, &addr1);
    twfRequire(b2_p1 != NULL, "l2 acquires binding to p1");
    twfRequire(b2_p1->socket != ls1->bindings_head->socket, "overlapping peer must acquire distinct socket");

    closeFixtureLine(fixture.prev, l1);
    closeFixtureLine(fixture.prev, l2);

    teardownFixture(&fixture);
}

// Case 20: Unregistered source on pooled packet-mode socket is dropped.
static void testCase20_UnregisteredPacketSourceDropped(void)
{
    twfSetCase("Case 20: Unregistered packet source dropped");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);
    wio_t                 *io = ls->bindings_head->socket->io;

    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 29999);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "unregistered"));

    twfRequireEqualU32(fixture.payload_calls, 0, "unregistered source must be dropped");

    closeFixtureLine(fixture.prev, l);

    teardownFixture(&fixture);
}

// Case 21: Packet-mode DNS acquisition failure preserves existing line bindings.
static void testCase21_PacketDnsFailurePreservesExistingBindings(void)
{
    twfSetCase("Case 21: Resolved packet binding failure drops only that peer queue");
    test_fixture_t fixture;
    setupFixtureSettings(&fixture,
                         "{\"balance-mode\":\"packet\",\"addresses\":["
                         "{\"address\":\"dest_context->address\",\"port\":\"dest_context->port\",\"weight\":1},"
                         "{\"address\":\"dest_context->address\",\"port\":\"dest_context->port\",\"weight\":1}]}");
    udpconnector_tstate_t *ts = tunnelGetState(fixture.connector);

    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);

    twfRequireEqualU32(ls->bindings_count, 1, "initial binding exists");

    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
    sockaddr_u                         addr2 = {0};
    sockaddrSetIpAddressPort(&addr2, "127.0.0.1", 20002);
    addresscontextFromSockAddr(&cache->dest_ctx, &addr2);
    addresscontextSetOnlyProtocol(&cache->dest_ctx, IP_PROTO_UDP);
    cache->has_context = true;
    testQueueWrite(ls, &cache->pending_queue, makeDatagram(&fixture, "dns_pending_1"));
    testQueueWrite(ls, &cache->pending_queue, makeDatagram(&fixture, "dns_pending_2"));

    buffer_queue_t *sibling = &ls->packet_destinations[1].pending_queue;
    testQueueWrite(ls, sibling, makeDatagram(&fixture, "sibling"));
    const size_t sibling_charge                           = bufferqueueGetCharge(sibling);
    ts->worker_pools[0].quiescing                         = true;
    twfRequire(udpconnectorTestFlushPacketDestinationQueue(fixture.connector, l, 0),
               "queue settlement unexpectedly destroyed the line");
    ts->worker_pools[0].quiescing = false;

    twfRequireEqualU32(ls->bindings_count, 1, "existing binding must be preserved");
    twfRequireEqualU32(bufferqueueGetEntryCount(&cache->pending_queue), 0, "failed peer queue must be dropped in full");
    twfRequire(! cache->has_context && ! cache->resolving, "failed peer cache must return to unresolved state");
    twfRequire(cache->pending_queue.budget == &ls->write_budget &&
                   bufferbudgetGetUsage(&ls->write_budget).charge == sibling_charge,
               "DNS failure/recreation lost the sibling budget or queue binding");
    testQueueWrite(ls, &cache->pending_queue, makeDatagram(&fixture, "recreated"));
    twfRequire(bufferbudgetGetUsage(&ls->write_budget).charge ==
                   sibling_charge + bufferqueueGetCharge(&cache->pending_queue),
               "recreated DNS queue bypassed budget");
    lineReuseBuffer(l, udpconnectorPopWrite(ls, &cache->pending_queue));
    lineReuseBuffer(l, udpconnectorPopWrite(ls, sibling));
    bufferbudgetAssertEmpty(&ls->write_budget);

    sockaddr_u addr3 = {0};
    sockaddrSetIpAddressPort(&addr3, "127.0.0.1", 20003);
    g_udpconnector_pool_test_fail_line_map_insert = true;
    twfRequire(udpconnectorAcquireBinding(fixture.connector, l, ls, &addr3) == NULL,
               "line-map publication fault must reject the new peer binding");
    g_udpconnector_pool_test_fail_line_map_insert = false;
    twfRequireEqualU32(ls->bindings_count, 1, "line-map rollback changed the existing line binding count");
    twfRequireEqualU32(ls->bindings_head->socket->active_bindings_count,
                       1,
                       "line-map rollback changed the existing socket binding count");

    closeFixtureLine(fixture.prev, l);

    teardownFixture(&fixture);
}

// Case 22: Mutable line context change acquires new binding and still accepts old peer reply.
static void testCase22_MutableContextChangeRetainsOldBinding(void)
{
    twfSetCase("Case 22: Mutable context payload path acquires a new peer and retains the old binding");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l      = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls     = lineGetState(l, fixture.connector);

    tunnelNextUpstreamPayload(fixture.prev, l, makeDatagram(&fixture, "send_p1"));
    twfRequireEqualU32(ls->bindings_count, 1, "the initial peer binding must be reused");

    sockaddr_u addr2 = {0};
    sockaddrSetIpAddressPort(&addr2, "127.0.0.1", 20002);
    address_context_t *dest_ctx = lineGetDestinationAddressContext(l);
    addresscontextFromSockAddr(dest_ctx, &addr2);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);

    tunnelNextUpstreamPayload(fixture.prev, l, makeDatagram(&fixture, "send_p2"));
    twfRequireEqualU32(ls->bindings_count, 2, "mutable context change must acquire P2");

    udpconnector_peer_key_t                    key2 = udpconnectorPeerKeyFromSockAddr(&addr2);
    const udpconnector_peer_binding_map_value *p2   = udpconnector_peer_binding_map_get(&ls->peer_bindings, key2);
    twfRequire(p2 != NULL && p2->second != NULL, "P2 was not published in the canonical line map");
    udpconnector_binding_t *b2 = p2->second;

    wio_t     *io  = b2->socket->io;
    sockaddr_u src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "old_p1_reply"));
    twfRequireEqualU32(fixture.payload_calls, 1, "old P1 reply delivered");

    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20002);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "new_p2_reply"));
    twfRequireEqualU32(fixture.payload_calls, 2, "new P2 reply delivered");

    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];

    /* A resolved mutable domain remains a cache hit while the line context
     * still names that domain. Rebuilding mutable context must not turn the
     * documented lazy cache into one DNS request per datagram. */
    sockaddr_u addr3 = {0};
    sockaddrSetIpAddressPort(&addr3, "127.0.0.1", 20003);
    addresscontextReset(&cache->dest_ctx);
    addresscontextDomainSetByString(&cache->dest_ctx, "localhost");
    addresscontextSetPort(&cache->dest_ctx, 20003);
    dns_resolved_addr_t resolved = {
        .addrlen = (socklen_t) sockaddrLen(&addr3),
        .family  = AF_INET,
    };
    memoryCopy(&resolved.addr, &addr3, (size_t) resolved.addrlen);
    twfRequire(udpconnectorApplyResolvedAddress(&cache->dest_ctx, &resolved), "failed to seed resolved domain cache");
    cache->has_context = true;

    addresscontextReset(dest_ctx);
    addresscontextDomainSetByString(dest_ctx, "localhost");
    addresscontextSetPort(dest_ctx, 20003);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);
    tunnelNextUpstreamPayload(fixture.prev, l, makeDatagram(&fixture, "same_resolved_domain"));
    twfRequireEqualU32(bufferqueueGetEntryCount(&cache->pending_queue), 0, "same mutable domain started redundant DNS");
    twfRequireEqualU32(ls->bindings_count, 3, "same resolved domain did not acquire its concrete peer binding");

    /* Conversely, an upstream context that already resolves the same domain
     * name to a different concrete address is authoritative. Domain spelling
     * must not hide a real peer change. */
    sockaddr_u addr4 = {0};
    sockaddrSetIpAddressPort(&addr4, "127.0.0.2", 20003);
    addresscontextReset(dest_ctx);
    addresscontextDomainSetByString(dest_ctx, "localhost");
    addresscontextSetPort(dest_ctx, 20003);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);
    dns_resolved_addr_t changed_resolution = {
        .addrlen = (socklen_t) sockaddrLen(&addr4),
        .family  = AF_INET,
    };
    memoryCopy(&changed_resolution.addr, &addr4, (size_t) changed_resolution.addrlen);
    twfRequire(udpconnectorApplyResolvedAddress(dest_ctx, &changed_resolution),
               "failed to prepare changed mutable domain resolution");
    tunnelNextUpstreamPayload(fixture.prev, l, makeDatagram(&fixture, "changed_domain_resolution"));
    twfRequireEqualU32(ls->bindings_count, 4, "changed concrete domain resolution reused the stale peer binding");

    addresscontextReset(&cache->dest_ctx);
    addresscontextDomainSetByString(&cache->dest_ctx, "localhost");
    addresscontextSetPort(&cache->dest_ctx, 20004);
    cache->has_context = true;
    cache->resolving   = true;

    sockaddr_u addr5 = {0};
    sockaddrSetIpAddressPort(&addr5, "127.0.0.1", 20004);
    addresscontextReset(dest_ctx);
    addresscontextFromSockAddr(dest_ctx, &addr5);
    addresscontextSetOnlyProtocol(dest_ctx, IP_PROTO_UDP);
    tunnelNextUpstreamPayload(fixture.prev, l, makeDatagram(&fixture, "new_context_during_dns"));
    twfRequireEqualU32(bufferqueueGetEntryCount(&cache->pending_queue),
                       0,
                       "mutable-context datagram was queued behind a different in-flight DNS peer");
    twfRequireEqualU32(ls->bindings_count, 4, "in-flight DNS context change created an unrequested binding");

    closeFixtureLine(fixture.prev, l);

    teardownFixture(&fixture);
}

// Case 23: A pinned ordinary Layer-4 line under packet balance mode remains a fixed pooled binding.
static void testCase23_PinnedNormalLineUsesFixedBinding(void)
{
    twfSetCase("Case 23: Pinned normal line uses a fixed pooled binding");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l_pinned  = startFixtureLine(&fixture, "127.0.0.1", 20001, true);
    udpconnector_lstate_t *ls_pinned = lineGetState(l_pinned, fixture.connector);
    twfRequire(ls_pinned->route_destination_pinned &&
                   ! addresscontextDestinationIsPinned(lineGetDestinationAddressContext(l_pinned)),
               "the UDP selector did not consume the pin exactly once");

    twfRequire(ls_pinned->fixed_binding != NULL, "pinned line has fixed binding");
    twfRequire(ls_pinned->bindings_count == 1, "pinned line publishes exactly one binding");

    closeFixtureLine(fixture.prev, l_pinned);

    teardownFixture(&fixture);
}

static void testFixedReplyPeer(void)
{
    for (unsigned pinned = 0; pinned < 2; ++pinned)
    {
        twfSetCase(pinned ? "pinned UDP reply retains the actual sender"
                          : "connection-balanced UDP reply retains the actual sender");
        test_fixture_t fixture;
        setupFixtureMode(&fixture, pinned ? kUdpConnectorBalanceModePacket : kUdpConnectorBalanceModeConnection);
        fixture.wants_peer          = true;
        line_t                *line = startFixtureLine(&fixture, "127.0.0.1", 20001, pinned != 0);
        udpconnector_lstate_t *ls   = lineGetState(line, fixture.connector);
        wio_t                 *io   = ls->fixed_binding->socket->io;
        address_context_t     *live = lineGetDestinationAddressContext(line);
        twfRequire(addresscontextSetIpAddressPortProtocol(live, "127.0.0.2", 53, IP_PROTO_UDP),
                   "failed to restore the requested peer");
        sockaddr_u sender = {0};
        sockaddrSetIpAddressPort(&sender, "127.0.0.1", 20001);
        wioSetPeerAddr(io, &sender.sa, sockaddrLen(&sender));
        udpconnectorOnSocketRecvFrom(io, sbufCreate(0));
        twfRequire(fixture.payload_calls == 1 && fixture.last_payload_len == 0 && fixture.last_sender.port == 20001 &&
                       addresscontextIsIpv4(&fixture.last_sender) &&
                       fixture.last_sender.ip_address.u_addr.ip4.addr == htonl(0x7f000001U) && live->port == 53,
                   "fixed reply used the live route as its sender");
        closeFixtureLine(fixture.prev, line);
        teardownFixture(&fixture);
    }
}

// Case 25: One normal packet-mode line uses IPv4 and IPv6 bindings and routes both reply families to the same line.
static void testCase25_DualFamilyPacketModeLineReplies(void)
{
    twfSetCase("Case 25: Dual-family packet-mode line routes IPv4 and IPv6 replies to same line");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    fixture.wants_peer        = true;
    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);

    wio_t     *io_v4   = ls->bindings_head->socket->io;
    sockaddr_u addr_v6 = {0};
    sockaddrSetIpAddressPort(&addr_v6, "::1", 20002);
    udpconnector_binding_t *b_v6 = udpconnectorAcquireBinding(fixture.connector, l, ls, &addr_v6);
    twfRequire(b_v6 != NULL, "acquired IPv6 binding for normal packet-mode line");

    wio_t *io_v6 = b_v6->socket->io;

    sockaddr_u src_v4 = {0};
    sockaddrSetIpAddressPort(&src_v4, "127.0.0.1", 20001);
    wioSetPeerAddr(io_v4, &src_v4.sa, sockaddrLen(&src_v4));
    udpconnectorOnSocketRecvFrom(io_v4, makeDatagram(&fixture, "v4_reply"));
    twfRequireEqualU32(fixture.payload_calls, 1, "v4 reply delivered");
    twfRequire(addresscontextIsIpv4(&fixture.last_sender) && fixture.last_sender.port == 20001,
               "IPv4 response lost its peer");

    sockaddr_u src_v6 = {0};
    sockaddrSetIpAddressPort(&src_v6, "::1", 20002);
    wioSetPeerAddr(io_v6, &src_v6.sa, sockaddrLen(&src_v6));
    // No headroom, so the receiver must replace the buffer before storing the sender.
    udpconnectorOnSocketRecvFrom(io_v6, sbufCreate(0));
    twfRequire(fixture.last_payload_len == 0, "empty response gained bytes");
    twfRequireEqualU32(fixture.payload_calls, 2, "v6 reply delivered");
    twfRequire(addresscontextIsIpv6(&fixture.last_sender) && fixture.last_sender.port == 20002,
               "IPv6 response lost its peer");

    closeFixtureLine(fixture.prev, l);

    teardownFixture(&fixture);
}

// Case 26: Finishing/expiring a multi-peer packet-mode line removes all bindings across all sockets and emits one
// Finish.
static void testCase26_MultiPeerPacketModeLineFinishRemovesAllBindings(void)
{
    twfSetCase("Case 26: Multi-peer packet-mode line Finish removes all bindings");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);

    sockaddr_u addr2 = {0};
    sockaddrSetIpAddressPort(&addr2, "127.0.0.1", 20002);
    udpconnectorAcquireBinding(fixture.connector, l, ls, &addr2);

    sockaddr_u addr3 = {0};
    sockaddrSetIpAddressPort(&addr3, "::1", 20003);
    udpconnectorAcquireBinding(fixture.connector, l, ls, &addr3);

    twfRequireEqualU32(ls->bindings_count, 3, "must have 3 bindings");

    closeFixtureLine(fixture.prev, l);

    udpconnector_tstate_t      *ts          = tunnelGetState(fixture.connector);
    udpconnector_worker_pool_t *worker_pool = &ts->worker_pools[0];
    twfRequire(worker_pool->v4_sockets == NULL && worker_pool->v6_sockets == NULL,
               "all sockets must be retired after multi-peer line finishes");

    teardownFixture(&fixture);
}

// Case 27: Unexpected socket close deduplicates a packet-mode line with multiple bindings on that socket.
static void testCase27_UnexpectedSocketCloseMultiBindingDeduplication(void)
{
    twfSetCase("Case 27: Unexpected socket close deduplicates multi-binding packet-mode line");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);

    line_t                *l  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(l, fixture.connector);

    sockaddr_u addr2 = {0};
    sockaddrSetIpAddressPort(&addr2, "127.0.0.1", 20002);
    udpconnector_binding_t *b2 = udpconnectorAcquireBinding(fixture.connector, l, ls, &addr2);

    twfRequire(b2 != NULL && b2->socket->active_bindings_count == 2, "both bindings on same socket");

    wioClose(b2->socket->io);
    twfReleaseObservedLine(l);

    twfRequireEqualU32(fixture.finish_calls, 1, "exactly one downstream Finish emitted");

    teardownFixture(&fixture);
}

// Case 28: WIO read and map publication failures leave no leaked state or descriptor.
static void testCase28_BindingPublicationFailureRollback(void)
{
    twfSetCase("Case 28: Socket and binding publication failures roll back cleanly");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    udpconnector_tstate_t      *ts          = tunnelGetState(fixture.connector);
    udpconnector_worker_pool_t *worker_pool = &ts->worker_pools[0];

#if defined(OS_LINUX)
    const uint32_t fd_count_before = countOpenFileDescriptors();
    g_fail_wio_read                = true;
    twfRequire(udpconnectorPoolSocketCreate(fixture.connector, worker_pool, AF_INET) == NULL,
               "wioRead failure must reject socket publication");
    twfRequireEqualU32(countOpenFileDescriptors(), fd_count_before, "wioRead failure leaked a UDP descriptor");
    twfRequire(worker_pool->v4_sockets == NULL && worker_pool->v4_sockets_count == 0,
               "wioRead failure published a pool socket");
#endif

    g_udpconnector_pool_test_fail_socket_map_insert = true;
    line_t *l                                       = startFixtureLine(&fixture, "127.0.0.1", 20001, false);
    twfRequire(! lineIsAlive(l), "socket-map publication must fail");
    g_udpconnector_pool_test_fail_socket_map_insert = false;

    twfRequire(worker_pool->v4_sockets == NULL && worker_pool->v4_sockets_count == 0,
               "socket-map failure retained an empty socket");
    twfReleaseObservedLine(l);
    twfRequireEqualU32(fixture.finish_calls, 1, "Init rollback must notify the downstream line owner");

    teardownFixture(&fixture);
}

// Case 29: Failure to create second same-peer socket rejects new line while existing lines remain operational.
static void testCase29_SecondSocketFailurePreservesExisting(void)
{
    twfSetCase("Case 29: Second socket creation failure preserves existing line");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);

    line_t *l1 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);

    udpconnector_tstate_t *ts                  = tunnelGetState(fixture.connector);
    char                  *saved_source_ip     = ts->source_ip;
    ts->source_ip                              = stringDuplicate("::1");
    line_t *l2                                 = startFixtureLine(&fixture, "127.0.0.1", 20001, false);
    twfRequire(! lineIsAlive(l2) && fixture.finish_calls == 1, "second socket creation must fail");
    twfReleaseObservedLine(l2);

    memoryFree(ts->source_ip);
    ts->source_ip = saved_source_ip;

    // Line 1 still works
    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    wio_t                 *io  = ls1->fixed_binding->socket->io;
    sockaddr_u             src = {0};
    sockaddrSetIpAddressPort(&src, "127.0.0.1", 20001);
    wioSetPeerAddr(io, &src.sa, sockaddrLen(&src));
    udpconnectorOnSocketRecvFrom(io, makeDatagram(&fixture, "l1_alive"));
    twfRequireEqualU32(fixture.payload_calls, 1, "line 1 payload delivered");

    closeFixtureLine(fixture.prev, l1);

    teardownFixture(&fixture);
}

// Case 30: Worker quiesce/stop cleans up all resources on correct WID including uninitialized slots.
static void testCase30_WorkerQuiesceStopCleanup(void)
{
    twfSetCase("Case 30: Worker quiesce/stop cleans up all resources");
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBuffer, kTwfDefaultSmallBufferSize);

    tunnel_t              *c  = tunnelCreate(NULL, sizeof(udpconnector_tstate_t), sizeof(udpconnector_lstate_t));
    udpconnector_tstate_t *ts = tunnelGetState(c);
    ts->fwmark                = -1;
    ts->worker_pools          = memoryAllocateZero(sizeof(*ts->worker_pools) * getWorkersCount());
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        ts->worker_pools[wid].wid = wid;
    }

    udpconnector_worker_pool_t *pool0        = &ts->worker_pools[0];
    udpconnector_pool_socket_t *pool0_socket = udpconnectorPoolSocketCreate(c, pool0, AF_INET);
    twfRequire(pool0_socket != NULL, "failed to create worker-0 socket");

    ww_lifecycle_context_t ctx = {0};

    // Quiesce worker 0 and worker 1
    udpconnectorTunnelOnWorkerQuiesce(c, 0, &ctx);
    twfRequire(pool0->quiescing, "pool 0 must be quiescing");
    twfRequire(wioGetCallBackRead(pool0_socket->io) == NULL, "quiesce left worker-0 read callback admitted");
#if defined(OS_LINUX)
    twfRequire((wioGetEvents(pool0_socket->io) & WW_READ) == 0, "quiesce left worker-0 read interest armed");
#endif

    tosSetCurrentWorker(1);
    udpconnectorTunnelOnWorkerQuiesce(c, 1, &ctx);
    udpconnector_worker_pool_t *pool1 = &ts->worker_pools[1];
    twfRequire(pool1->quiescing, "pool 1 must be quiescing");

    // Stop worker 1 then worker 0
    udpconnectorTunnelOnWorkerStop(c, 1, &ctx);

    tosSetCurrentWorker(0);
    udpconnectorTunnelOnWorkerStop(c, 0, &ctx);

    twfRequire(pool0->v4_sockets == NULL, "pool 0 sockets must be drained");
    twfRequire(pool1->v4_sockets == NULL, "pool 1 sockets must be drained");

    udpconnectorTunnelDestroy(c, &ctx);
    tosWorkerEnvTeardown(&env);

    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModeConnection);
    line_t                *l1  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t                *l2  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);
    udpconnector_lstate_t *ls1 = lineGetState(l1, fixture.connector);
    twfRequire(ls1->fixed_binding->socket->active_bindings_count == 2,
               "active drain subcase did not create a shared socket");

    drainFixtureWorker(&fixture);
    twfRequire(l1->aborting && l2->aborting && ! fixture.finish_calls,
               "worker drain emitted an ordinary Finish or missed a shared peer");

    udpconnector_tstate_t *fixture_ts = tunnelGetState(fixture.connector);
    twfRequire(fixture_ts->worker_pools[0].v4_sockets == NULL && fixture_ts->worker_pools[0].active_bindings_count == 0,
               "worker drain retained shared socket ownership");
    twfRequire(! lineIsAlive(l1) && ! lineIsAlive(l2), "worker drain did not settle both owners");
    twfReleaseObservedLine(l1);
    twfReleaseObservedLine(l2);
    teardownFixture(&fixture);
}

#if WW_HAVE_SPLICE
/* All three lines are source-owned normal lines; packet balance changes only
 * destination selection. The source chooses the sibling from the actual first
 * notification, independently of the socket map's iteration order. */
static void sendOnRetiringSibling(test_fixture_t *f, line_t *notified)
{
    f->on_finish = NULL;
    twfRequireEqualU32(f->finish_calls, 1, "sibling injection must run during first Finish");
    line_t *sibling = f->retirement_lines[notified == f->retirement_lines[0] ? 1 : 0];
    twfRequire(lineIsAlive(sibling), "sibling must still be alive before its Finish");
    udpconnector_lstate_t *ls = lineGetState(sibling, f->connector);
    twfRequire((! lineTunnelIsAttached(sibling, f->connector) || ls->socket_lost) && ls->idle_handle == NULL &&
                   ls->bindings_head == NULL && ls->bindings_count == 0 && ls->packet_destinations == NULL,
               "all retiring sibling bindings, idle handles and DNS caches must be detached before Finish");
    twfRequire(bufferbudgetGetUsage(&ls->write_budget).charge == 0, "retired sibling retained queued datagrams");
    ++f->sibling_actions;
    g_nested_retirement_send = true;
    sbuf_t *buf = f->retirement_path == 0 ? makeDatagram(f, "rejected sibling") : udpTestSplicePayload(f->env.pool);
    if (sbufIsSplice(buf))
    {
        sbufShiftLeft(buf, 3);
        sbufWrite(buf, "pre", 3);
    }
    tunnelNextUpstreamPayload(f->prev, sibling, buf);
    twfRequire(lineIsAlive(sibling), "admission refusal must leave notification to close handler");
    twfRequire(bufferbudgetGetUsage(&ls->write_budget).bytes == 0, "nested refusal retained queued bytes");
}

static void testRetiringSibling(unsigned mode, unsigned path)
{
    twfSetCase(mode ? "Closing socket rejects live packet-balance sibling"
                    : "Closing socket rejects live connection-balance sibling");
    const uint32_t fd_count          = countOpenFileDescriptors();
    const uint32_t retained_pipe_fds = 2U * sbufSplicePoolCount();
    test_fixture_t f;
    setupFixtureMode(&f, mode ? kUdpConnectorBalanceModePacket : kUdpConnectorBalanceModeConnection);
    line_t *a           = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t *b           = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    line_t *other       = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    udpconnector_lstate_t *a_ls     = lineGetState(a, f.connector);
    udpconnector_lstate_t *b_ls     = lineGetState(b, f.connector);
    udpconnector_lstate_t *other_ls = lineGetState(other, f.connector);
    twfRequire(a_ls->bindings_head->socket == b_ls->bindings_head->socket &&
                   a_ls->bindings_head->socket != other_ls->bindings_head->socket,
               "fixture must have two shared bindings and one unrelated socket");
    for (unsigned i = 0; i < 2; ++i)
    {
        line_t                *line = i == 0 ? a : b;
        udpconnector_lstate_t *ls   = lineGetState(line, f.connector);
        ls->peer_addr               = addresscontextToSockAddr(lineGetDestinationAddressContext(line));
        if (mode)
        {
            addresscontextCopy(&ls->packet_destinations[0].dest_ctx, lineGetDestinationAddressContext(line));
            ls->packet_destinations[0].has_context = true;
        }
        if (path == 2)
        {
            buffer_queue_t *queue = &ls->packet_destinations[0].pending_queue;
            testQueueWrite(ls, queue, makeDatagram(&f, "admitted ordinary datagram"));
            testQueueWrite(ls, queue, udpTestSplicePayload(f.env.pool));
        }
    }
    other_ls->peer_addr = addresscontextToSockAddr(lineGetDestinationAddressContext(other));
    if (mode)
    {
        addresscontextCopy(&other_ls->packet_destinations[0].dest_ctx, lineGetDestinationAddressContext(other));
        other_ls->packet_destinations[0].has_context = true;
    }
    f.retirement_lines[0] = a;
    f.retirement_lines[1] = b;
    f.retirement_path     = path;
    f.on_finish           = sendOnRetiringSibling;
    udp_test_retire_send  = true;
    wloopEnterOperation();
    tunnelNextUpstreamPayload(f.prev, a, udpTestSplicePayload(f.env.pool));
    twfRequire(tunnelDispatchHasRunnableEntries(a) && tunnelDispatchHasRunnableEntries(b) &&
                   ! tunnelDispatchHasRunnableEntries(other) && tunnelDispatchCanStartBatch(other),
               "shared socket loss must hold only the affected lines");
    wloopLeaveOperation(f.env.loop);
    g_nested_retirement_send = false;
    twfRequire(! udp_test_retire_send, "retirement injection did not reach the shared sender");
    twfRequireEqualU32(f.sibling_actions, 1, "nested sibling action did not execute exactly once");
    twfRequireEqualU32(f.finish_calls, 2, "retirement reflected or duplicated Finish");
    twfRequire(! lineIsAlive(a) && ! lineIsAlive(b), "both affected lines must retire");
    twfRequireEqualU32(atomicLoadU32Relaxed(&a->allocation_refs), 1, "retirement leaked first line reference");
    twfRequireEqualU32(atomicLoadU32Relaxed(&b->allocation_refs), 1, "retirement leaked sibling line reference");
    udpconnector_tstate_t *ts = tunnelGetState(f.connector);
    twfRequire(ts->worker_pools[0].active_bindings_count == 1, "retirement retained affected binding entries");
    twfRequire(lineIsAlive(other), "retirement killed unrelated line");
    wio_t *unrelated = other_ls->bindings_head->socket->io;
    twfRequire(! wioIsClosed(unrelated), "retirement closed unrelated socket");
    g_capture_wio_write = true;
    tunnelNextUpstreamPayload(f.prev, other, makeDatagram(&f, "still usable"));
    g_capture_wio_write = false;
    twfRequireEqualU32(g_captured_wio_write_calls, 1, "unrelated socket did not send");
    twfRequire(g_captured_wio_write_io == unrelated, "unrelated send changed socket");
    twfRequire(g_captured_wio_write_result == 12, "real unrelated datagram send failed");
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(b);
    closeFixtureLine(f.prev, other);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
    /* Lazy-created healthy pipe pairs outlive this worker fixture. Account for
     * exactly the shared inventory's retained descriptors in the leak check. */
    const uint32_t expected_fd_count = fd_count - retained_pipe_fds + 2U * sbufSplicePoolCount();
    twfRequireEqualU32(countOpenFileDescriptors(), expected_fd_count, "sibling retirement leaked descriptors");
}

static void poisonAndFinish(wevent_t *event)
{
    test_fixture_t        *fixture = weventGetUserdata(event);
    line_t                *a       = fixture->retirement_lines[0];
    line_t                *b       = fixture->retirement_lines[1];
    udpconnector_lstate_t *first   = lineGetState(a, fixture->connector);
    udpconnector_lstate_t *second  = lineGetState(b, fixture->connector);
    wio_t                 *io      = first->bindings_head->socket->io;
    twfRequire(second->bindings_head->socket->io == io, "expected a shared socket");
    const int    fd          = wioGetFD(io);
    const size_t checked_out = masterpoolGetCheckedOut(fixture->env.wios_master);
    udp_test_retire_send = true;
    tunnelNextUpstreamPayload(fixture->prev, a, udpTestSplicePayload(fixture->env.pool));
    twfRequire(! udp_test_retire_send && ! wioExists(event->loop, fd) &&
                   masterpoolGetCheckedOut(fixture->env.wios_master) + 1 == checked_out &&
                   ! lineTunnelIsAttached(a, fixture->connector) && ! lineCanStartWork(b, fixture->connector) &&
                   second->socket_lost && second->bindings_head == NULL && second->idle_handle == NULL &&
                   tunnelDispatchHasRunnableEntries(a) && tunnelDispatchHasRunnableEntries(b) &&
                   fixture->finish_calls == 0,
               "terminal write did not detach both lines and publish their pending work before returning");

    // Neither the old peer nor a new peer may borrow or replace the failed socket.
    g_nested_retirement_send = true;
    tunnelNextUpstreamPayload(fixture->prev, b, makeDatagram(fixture, "same peer"));
    addresscontextSetPort(lineGetDestinationAddressContext(b), 20300);
    tunnelNextUpstreamPayload(fixture->prev, b, makeDatagram(fixture, "different peer"));
    g_nested_retirement_send = false;
    twfRequire(second->bindings_count == 0, "poisoned line acquired a new binding");

    tunnelCloseFrom(fixture->prev, a);
    twfRequire(! lineTunnelIsAttached(a, fixture->prev) && lineIsAlive(b) && fixture->finish_calls == 0,
               "source close interrupted queued Finish or sibling cleanup");
}

static void testPoisonedSocketBatch(void)
{
    twfSetCase("UDP terminal write retires shared bindings before the next submission");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t *a = fixture.retirement_lines[0] = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    line_t *b = fixture.retirement_lines[1]   = createAndInitLineIpv4(&fixture, "127.0.0.1", 20002);
    udpconnector_packet_dns_request_t *first  = udpconnectorTestCreatePacketDnsRequest(fixture.connector, a, 0);
    udpconnector_packet_dns_request_t *second = udpconnectorTestCreatePacketDnsRequest(fixture.connector, b, 0);
    wevent_t                           event  = {.cb = poisonAndFinish, .userdata = &fixture};
    twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "failed to dispatch UDP poisoning");
    twfRequire(! lineIsAlive(a) && ! lineIsAlive(b) && fixture.finish_calls == 1 &&
                   udpconnectorTestGetSocketCount(fixture.connector, 0, AF_INET) == 0,
               "pending socket close retained a binding or reflected Finish");
    twfRequire(first->cancelled && second->cancelled && twfLineRefCount(a) == 2 && twfLineRefCount(b) == 2,
               "pending DNS requests retained authority or lost their allocation holds");
    udpconnectorTestCompletePacketDnsShutdown(first);
    udpconnectorTestCompletePacketDnsShutdown(second);
    twfRequire(fixture.finish_calls == 1, "late DNS completion called a retired sibling");
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(b);
    twfRequireNoLeakedBuffers();
    teardownFixture(&fixture);
}

static void testSpliceRetirementDuringDnsFlush(void)
{
    twfSetCase("UDP packet destination stops draining after socket retirement");
    test_fixture_t f;
    setupFixtureMode(&f, kUdpConnectorBalanceModePacket);
    line_t *a = createAndInitLineIpv4(&f, "127.0.0.1", 20001);
    line_t *b = createAndInitLineIpv4(&f, "127.0.0.1", 20002);
    udpconnector_lstate_t             *ls    = lineGetState(a, f.connector);
    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
    addresscontextCopy(&cache->dest_ctx, lineGetDestinationAddressContext(a));
    cache->has_context = true;
    testQueueWrite(ls, &cache->pending_queue, udpTestSplicePayload(f.env.pool));
    testQueueWrite(ls, &cache->pending_queue, udpTestSplicePayload(f.env.pool));
    g_capture_wio_write  = true;
    udp_test_retire_send = true;
    twfRequire(! udpconnectorTestFlushPacketDestinationQueue(f.connector, a, 0),
               "DNS queue continued after owner death");
    g_capture_wio_write = false;
    twfRequire(g_captured_wio_write_calls == 1 && g_captured_wio_write_result == kWioWriteTerminal,
               "terminal UDP write lost its result or attempted to send the remaining queue");
    twfRequire(! udp_test_retire_send && ! lineIsAlive(a) && ! lineIsAlive(b),
               "failed DNS queue send did not retire both owners");
    twfRequireEqualU32(f.finish_calls, 2, "retirement reflected or duplicated Finish");
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(b);
    twfRequireNoLeakedBuffers();
    teardownFixture(&f);
}
#endif

static void setPendingPacketDns(test_fixture_t *fixture, line_t *line)
{
    udpconnector_lstate_t *ls      = lineGetState(line, fixture->connector);
    address_context_t *destination = lineGetDestinationAddressContext(line);
    addresscontextReset(destination);
    addresscontextDomainSetByString(destination, "pending.test");
    addresscontextSetPort(destination, 20002);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
    addresscontextCopy(&cache->dest_ctx, destination);
    cache->has_context = true;
    cache->resolving   = true;
}

static void queueDuringDnsCompletion(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    tunnelNextUpstreamPayload(t, line, buf);
}

static void refuseResolvedPeer(test_fixture_t *fixture, line_t *line)
{
    udpconnector_lstate_t             *ls    = lineGetState(line, fixture->connector);
    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
    addresscontextReset(&cache->dest_ctx);
    twfRequire(addresscontextSetIpAddressPortProtocol(&cache->dest_ctx, "127.0.0.1", 20002, IP_PROTO_UDP),
               "cannot set resolved peer");
    g_udpconnector_pool_test_fail_line_map_insert = true;
    twfRequire(udpconnectorTestFlushPacketDestinationQueue(fixture->connector, line, 0), "failed to settle DNS queue");
    g_udpconnector_pool_test_fail_line_map_insert = false;
}

static void completeBeforeQueuedDatagram(wevent_t *event)
{
    test_fixture_t *fixture   = weventGetUserdata(event);
    line_t         *line      = fixture->reentrant_close_line;
    if (event->privdata != NULL)
    {
        fixture->prev->fnPayloadD = queueDuringDnsCompletion;
        tunnelPrevDownstreamPayload(fixture->connector, line, event->privdata);
    }
    refuseResolvedPeer(fixture, line);
    setPendingPacketDns(fixture, line);
}

typedef enum
{
    kDnsReply,
    kDnsYieldAtConnector,
    kDnsYieldAtResolver
} dns_replay_t;

static void testPacketDnsPressureFeedback(dns_replay_t mode)
{
    twfSetCase("UDP DNS release waits for input at the connector while a later relay can renew pressure");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t *line                 = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    fixture.reentrant_close_line = line;
    udpconnector_lstate_t *ls    = lineGetState(line, fixture.connector);
    setPendingPacketDns(&fixture, line);
    sbuf_t *first = twfTrackAcquired(sbufCreate(kUdpMinPauseQueueSize));
    sbufSetLength(first, 1);
    tunnelNextUpstreamPayload(fixture.prev, line, first);
    twfRequire(tunnelConsumerPaused(fixture.prev, line, true), "initial DNS wait did not pause");
    if (mode == kDnsYieldAtConnector)
    {
        sbuf_t *second = twfTrackAcquired(sbufCreate(1));
        sbufAppendBytesInPlace(second, "B", 1);
        tunnelNextUpstreamPayload(fixture.prev, line, second);
    }
    twf_adapter_yield_t pending = {0};
    if (mode != kDnsReply)
        twfAdapterYieldStart(&pending, kTunnelDispatchQuantum);
    wevent_t event = {.cb       = completeBeforeQueuedDatagram,
                      .userdata = &fixture,
                      .privdata = mode == kDnsYieldAtConnector ? NULL : makeDatagram(&fixture, "B")};
    twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "UDP DNS completion wake did not run");
    if (mode != kDnsReply)
    {
        twfAdapterYieldFinish(&pending);
        // A reversal from the application first queues at the private resolver.
        // Only a datagram already at the connector keeps the original hold.
        const bool at_input = mode == kDnsYieldAtConnector;
        tunnel_t  *receiver = at_input ? fixture.connector : udpconnectorTunnelGetEntryTunnel(fixture.connector);
        twfRequire(tunnelReceiverPayloadPending(receiver, line, true) &&
                       tunnelInputReleasing(fixture.connector, line, true) == at_input &&
                       tunnelConsumerPaused(fixture.prev, line, true) == at_input,
                   "UDP release waited on the wrong input");
        discard wloopProcessEvents(fixture.env.loop, 0);
    }
    buffer_queue_t *queue  = &ls->packet_destinations[0].pending_queue;
    twfRequire(tunnelConsumerPaused(fixture.prev, line, true) && bufferqueueGetEntryCount(queue) == 1 &&
                   memoryEqual(sbufGetRawPtr(bufferqueueFront(queue)), "B", 1),
               "UDP DNS replay lost a datagram or its pressure hold");
    if (mode == kDnsYieldAtConnector)
        twfRequire(bufferbudgetGetUsage(&ls->write_budget).charge < kUdpMinPauseQueueSize &&
                       ! tunnelInputGated(fixture.connector, line, true),
                   "replayed subthreshold lookup closed the gate before reaching 1 KiB");
    refuseResolvedPeer(&fixture, line);
    twfRequire(! tunnelConsumerPaused(fixture.prev, line, true), "UDP DNS queue did not release its final hold once");
    closeFixtureLine(fixture.prev, line);
    twfRequireNoLeakedBuffers();
    teardownFixture(&fixture);
}

static void testQueueAdmission(void)
{
    for (unsigned close_on_pause = 0; close_on_pause < 2; ++close_on_pause)
    {
        twfSetCase("UDP DNS queue publishes older input before holding later datagrams");
        test_fixture_t fixture;
        setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
        line_t *line = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
        setPendingPacketDns(&fixture, line);
        udpconnector_lstate_t *ls                = lineGetState(line, fixture.connector);
        sbuf_t *buf               = sbufCreate(kUdpMinPauseQueueSize);
        sbufSetLength(buf, 1);
        sbufWrite(buf, "A", 1);
        tunnelNextUpstreamPayload(fixture.prev, line, buf);
        twfRequire(tunnelConsumerPaused(fixture.prev, line, true) && tunnelInputHeld(fixture.connector, line, true) &&
                       bufferqueueGetEntryCount(&ls->packet_destinations[0].pending_queue) == 1,
                   "DNS pressure did not protect the first queued datagram");
        if (close_on_pause)
            tunnelCloseFrom(fixture.prev, line);
        else
        {
            tunnelNextUpstreamPayload(fixture.prev, line, makeDatagram(&fixture, "B"));
            udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
            twfRequire(bufferqueueGetEntryCount(&cache->pending_queue) == 1 &&
                           lineQueuedPayloadCount(line, true) == 1 && linePayloadParked(line, true) &&
                           memoryEqual(sbufGetRawPtr(bufferqueueFront(&cache->pending_queue)), "A", 1),
                       "nested UDP input bypassed the DNS gate");
            dns_resolved_addr_t answer  = {.family = AF_INET, .addrlen = sizeof(struct sockaddr_in)};
            struct sockaddr_in *address = (struct sockaddr_in *) &answer.addr;
            address->sin_family         = AF_INET;
            address->sin_addr.s_addr    = htonl(INADDR_LOOPBACK);
            twfRequire(udpconnectorApplyResolvedAddress(&cache->dest_ctx, &answer), "could not construct DNS handoff");
            cache->resolving = false;
#ifdef OS_LINUX
            expected_datagrams = "AB";
#endif
            twfRequire(udpconnectorTestFlushPacketDestinationQueue(fixture.connector, line, 0),
                       "DNS handoff failed on a live peer");
#ifdef OS_LINUX
            twfRequire(! *expected_datagrams, "UDP replay missed a datagram");
            expected_datagrams = NULL;
#endif
            twfRequire(! bufferbudgetGetUsage(&ls->write_budget).charge && ! lineQueuedPayloadCount(line, true) &&
                           ! tunnelInputGated(fixture.connector, line, true) &&
                           ! tunnelConsumerPaused(fixture.prev, line, true),
                       "DNS replay retained accounting or failed to release the producer");
            tunnelCloseFrom(fixture.prev, line);
        }
        twfRequire(! lineIsAlive(line), "UDP Pause Finish left owned line alive");
        twfReleaseObservedLine(line);
        teardownFixture(&fixture);
    }

    twfSetCase("UDP empty datagrams exhaust a bounded DNS queue");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t *line = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t *ls = lineGetState(line, fixture.connector);
    setPendingPacketDns(&fixture, line);
    const size_t capacity     = kUdpMaxPauseQueueSize / 2 - sizeof(sbuf_t) - kSbufAllocationAlignment;
    sbuf_t      *first        = sbufCreate((uint32_t) capacity);
    sbuf_t      *second       = sbufCreate((uint32_t) capacity);
    // Pressure now protects the next admission. Exercise the private
    // budget directly, then drive actual overflow on a first delivery.
    testQueueWrite(ls, &ls->packet_destinations[0].pending_queue, first);
    testQueueWrite(ls, &ls->packet_destinations[0].pending_queue, second);
    twfRequire(bufferbudgetGetUsage(&ls->write_budget).charge == kUdpMaxPauseQueueSize &&
                   bufferbudgetGetUsage(&ls->write_budget).bytes == 0,
               "UDP exact capacity ceiling was not admitted");
    sbuf_t *extra = sbufCreate(0);
    twfRequire(! udpconnectorQueueWrite(ls, &ls->packet_destinations[0].pending_queue, &extra) && extra != NULL,
               "DNS queue exceeded its exact capacity");
    lineReuseBuffer(line, extra);
    lineReuseBuffer(line, udpconnectorPopWrite(ls, &ls->packet_destinations[0].pending_queue));
    lineReuseBuffer(line, udpconnectorPopWrite(ls, &ls->packet_destinations[0].pending_queue));
    bufferbudgetAssertEmpty(&ls->write_budget);
    tunnelNextUpstreamPayload(fixture.prev, line, twfTrackAcquired(sbufCreate(kUdpMaxPauseQueueSize)));
    twfRequire(! lineIsAlive(line) && fixture.finish_calls == 1, "UDP capacity overflow did not settle owner");
    twfReleaseObservedLine(line);
    teardownFixture(&fixture);
}

static void testDisabledPacketDnsDropsUnresolvedPeer(void)
{
    twfSetCase("disabled UDP packet DNS drops unresolved peers and preserves numeric sends");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t                *line    = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_tstate_t *ts      = tunnelGetState(fixture.connector);
    udpconnector_lstate_t *ls      = lineGetState(line, fixture.connector);
    ts->dns_policy                 = (dns_policy_t) {.supplied = true, .resolve = false};
    address_context_t *destination = lineGetDestinationAddressContext(line);
    addresscontextReset(destination);
    addresscontextDomainSetByString(destination, "disabled.example");
    addresscontextSetPort(destination, 20002);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    const uint32_t refs = twfLineRefCount(line);
    tunnelNextUpstreamPayload(fixture.prev, line, makeDatagram(&fixture, "drop unresolved"));
    twfRequire(lineIsAlive(line) && fixture.finish_calls == 0, "disabled DNS closed its borrowed line");
    twfRequire(twfLineRefCount(line) == refs && ls->packet_dns_requests == NULL,
               "disabled DNS submitted an asynchronous request");
    twfRequire(bufferbudgetGetUsage(&ls->write_budget).charge == 0, "disabled DNS retained the datagram");
    twfRequireEqualU32(ls->bindings_count, 1, "unresolved peer acquired a socket binding");
    addresscontextReset(destination);
    twfRequire(addresscontextSetIpAddress(destination, "127.0.0.1"), "set numeric destination");
    addresscontextSetPort(destination, 20002);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    tunnelNextUpstreamPayload(fixture.prev, line, makeDatagram(&fixture, "numeric succeeds"));
    twfRequireEqualU32(ls->bindings_count, 2, "disabled DNS refused a numeric destination");
    closeFixtureLine(fixture.prev, line);
    teardownFixture(&fixture);
}

static void testPacketDnsQuiesceDoesNotResume(void)
{
    twfSetCase("custom UDP DNS cancellation settles pending pause without callbacks");
    test_fixture_t fixture;
    setupFixtureMode(&fixture, kUdpConnectorBalanceModePacket);
    line_t                            *line  = createAndInitLineIpv4(&fixture, "127.0.0.1", 20001);
    udpconnector_lstate_t             *ls    = lineGetState(line, fixture.connector);
    udpconnector_packet_destination_t *cache = &ls->packet_destinations[0];
    testQueueWrite(ls, &cache->pending_queue, makeDatagram(&fixture, "pending DNS"));
    cache->resolving     = true;
    tunnelHoldUpstreamInput(fixture.connector, line);
    twfRequire(tunnelConsumerPaused(fixture.prev, line, true) && tunnelInputHeld(fixture.connector, line, true),
               "pending DNS hold was not published");
    const uint32_t refs  = twfLineRefCount(line);
    udpconnectorTestCompletePacketDnsShutdown(udpconnectorTestCreatePacketDnsRequest(fixture.connector, line, 0));
    twfRequire(tunnelConsumerPaused(fixture.prev, line, true) && fixture.finish_calls == 0,
               "DNS quiescence emitted an application callback");
    twfRequire(lineIsAlive(line) && twfLineRefCount(line) == refs && ls->packet_dns_requests == NULL,
               "DNS quiescence failed to settle its borrowed-line reference");
    twfRequire(! cache->resolving && ! cache->has_context && bufferbudgetGetUsage(&ls->write_budget).charge == 0,
               "DNS quiescence retained pending datagrams or destination state");
    closeFixtureLine(fixture.prev, line);
    teardownFixture(&fixture);
}

static void testWeightedDnsFailure(void)
{
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "failed to initialize weighted selection");
    frandInit();
    testCase21_PacketDnsFailurePreservesExistingBindings();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
}

#ifdef OS_LINUX
#include "udpconnector_activity.h"
#endif
int main(int argc, char **argv)
{
    GSTATE.workers_count   = 1;
    GSTATE.domain_strategy = kDsPreferIpV4;
#ifdef OS_LINUX
    if (argc == 2 && stringCompare(argv[1], "--activity") == 0)
    {
        controlled_udp_sockets = true;
        testPausedConnectorReadAtDeadline();
        testConnectorActivity();
        testQueueAdmission();
        for (dns_replay_t mode = kDnsReply; mode <= kDnsYieldAtResolver; ++mode)
            testPacketDnsPressureFeedback(mode);
        testPacketDnsQuiesceDoesNotResume();
        testCase14_IdleDeadlinesExpireSeparately();
        testCase15_UnexpectedSocketCloseReentrancy();
        testWeightedDnsFailure();
        for (receive_est_case_t mode = kEstDeliver; mode < kEstQuiesce; ++mode)
        {
            testReceiveEstFeedback(mode, false);
            testReceiveEstFeedback(mode, true);
        }
        testReceiveEstFeedback(kEstQuiesce, true);
#if WW_HAVE_SPLICE
        testPoisonedSocketBatch();
        testSpliceRetirementDuringDnsFlush();
#endif
        return 0;
    }
#endif
    testDomainSettings();
    testRandomPortSettings();
    testQueueAdmission();
    for (dns_replay_t mode = kDnsReply; mode <= kDnsYieldAtResolver; ++mode)
        testPacketDnsPressureFeedback(mode);
#if defined(OS_LINUX)
    testInitAdmissionSettlement();
    testFinalPacketBindingAdmission();
#endif
    (void) argc;
    (void) argv;

#if WW_HAVE_SPLICE
    if (argc == 2)
    {
        testRetiringSibling(stringCompare(argv[1], "packet") == 0, 0);
        return 0;
    }
    for (unsigned mode = 0; mode < 2; ++mode)
        for (unsigned path = 0; path < (mode ? 3U : 2U); ++path)
            testRetiringSibling(mode, path);
    testPoisonedSocketBatch();
    testSpliceRetirementDuringDnsFlush();
#endif
    testCase1_DifferentPeersShareSocket();
    for (receive_est_case_t mode = kEstDeliver; mode <= kEstSocketLoss; ++mode)
    {
        testReceiveEstFeedback(mode, false);
        testReceiveEstFeedback(mode, true);
    }
    testReceiveEstFeedback(kEstQuiesce, true);
    testCase2_SamePeerCollidesToNewSocket();
    testCase3_DomainAndLiteralCollision();
    testCase4_FamilyAndScopeIsolation();
    testCase5_HashCollisionSeamRouting();
    testCase6_WorkerAndConnectorPoolIsolation();
    testCase7_ReverseOrderReplies();
    testCase8_UnknownPeerDropped();
    testCase9_LinePauseAndResume();
    testCase10_FinishLineAMarksDraining();
    testCase11_NewCannotJoinDrainingSocket();
    testCase12_DelayedDatagramToDrainingSocketDropped();
    testCase13_FinishLastBindingReclaimsSocket();
    testCase14_IdleDeadlinesExpireSeparately();
    testCase15_UnexpectedSocketCloseReentrancy();
    testCase17_PacketModeNormalLinesShareSocket();
    testCase18_MultiPeerPacketModeLineAcquisitionAndReplies();
    testCase19_PacketModeLinesOverlappingPeerCollision();
    testCase20_UnregisteredPacketSourceDropped();
    testWeightedDnsFailure();
    testCase22_MutableContextChangeRetainsOldBinding();
    testCase23_PinnedNormalLineUsesFixedBinding();
    testFixedReplyPeer();
    testCase25_DualFamilyPacketModeLineReplies();
    testCase26_MultiPeerPacketModeLineFinishRemovesAllBindings();
    testCase27_UnexpectedSocketCloseMultiBindingDeduplication();
    testCase28_BindingPublicationFailureRollback();
    testCase29_SecondSocketFailurePreservesExisting();
    testCase30_WorkerQuiesceStopCleanup();
    testDisabledPacketDnsDropsUnresolvedPeer();
    testPacketDnsQuiesceDoesNotResume();

    printf("ALL UDP CONNECTOR SOCKET POOL TESTS PASSED\n");
    return 0;
}
