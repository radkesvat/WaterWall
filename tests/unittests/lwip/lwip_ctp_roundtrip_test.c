/*
 * Covers: lwip ctp roundtrip; the explicit inputs, callbacks and expected results below define this
 * suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: chooseRemotePort
 * Checksum cases: mixed requested/unrequested return packets traverse CTP's forced byte-message queue;
 * corrupted requested IPv4/transport checksums must be repaired for the existing TCP/UDP echo assertions.
 * Each TCP active open selects classic and exchanges data with a default BBRv3 PTC peer.
 * Checks: Exact return/byte/order and resource-count oracles in the explicit case bodies.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.lwip_ctp_roundtrip_unit
 */
#include "ConnectionToPackets/structure.h"
#include "PacketsToConnection/interface.h"
#include "devices/device_flow_affinity.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_progress.h"
#include "port_registry.h"
#include "worker_messages.h"

/* Suite-owned abort() preserves its original failure boundary. */

#include "test_assert.h"

#define CHECK(x)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (! TEST_CHECK(x, "requirement failed"))                                                                     \
        {                                                                                                              \
            abort();                                                                                                   \
        }                                                                                                              \
    } while (0)

#include "lwip_udp_length_cases.h"

static tunnel_t         *ctp, *ptc, *resolver, *source, *wire, *echo;
static tunnel_chain_t   *chain;
static node_t            ctp_node, ptc_node;
static pthread_barrier_t barrier;
static line_t           *clients[2][2];
static unsigned          received[2][2], established[2], routed_other[2];
static atomic_bool       finished[2];
static uint16_t          local_ports[2][2];
static uint16_t          ports[2], expected_local[2];
static bool              packet_initialized[2];
static bool              reserve_bytes[2];
static unsigned          reserved_count[2];
static unsigned          udp_length_received[2];
static bool              udp_length_started[2];
static uint64_t          udp_length_generation[2];
static unsigned          return_packets[2][2], requested_returns[2][2];

void __real_nodemanagerQuiesceWorker(wid_t);
void __wrap_nodemanagerQuiesceWorker(wid_t);
void __real_nodemanagerStopWorkerResources(wid_t);
void __wrap_nodemanagerStopWorkerResources(wid_t);
void __real_workerMessagesDestroyDetached(worker_message_queue_t *);
void __wrap_workerMessagesDestroyDetached(worker_message_queue_t *);
void __wrap_nodemanagerQuiesceWorker(wid_t wid)
{
    __real_nodemanagerQuiesceWorker(wid);
}
static void closeClient(wid_t wid, unsigned protocol)
{
    line_t *line = clients[wid][protocol];
    CHECK(line != NULL && lineIsAlive(line));
    clients[wid][protocol] = NULL;
    tunnelCloseFrom(source, line);
}
void __wrap_nodemanagerStopWorkerResources(wid_t wid)
{
    /* Exercise both legal node/source orders on the same live bridge. */
    if (wid == 0)
        ctp->onWorkerStop(ctp, wid);
    if (clients[wid][1])
        closeClient(wid, 1);
    if (wid == 1)
        ctp->onWorkerStop(ctp, wid);
    ptc->onWorkerStop(ptc, wid);
    __real_nodemanagerStopWorkerResources(wid);
}
void __wrap_workerMessagesDestroyDetached(worker_message_queue_t *queue)
{
    __real_workerMessagesDestroyDetached(queue);
}
static void rendezvous(void)
{
    int r = pthread_barrier_wait(&barrier);
    CHECK(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD);
}
static sbuf_t *bytes(line_t *line, const char *text)
{
    unsigned n = (unsigned) strlen(text);
    sbuf_t  *b = bufferpoolGetBestFit(lineGetBufferPool(line), n, 0);
    CHECK(b);
    sbufSetLength(b, n);
    memcpy(sbufGetMutablePtr(b), text, n);
    return b;
}
static unsigned protocolOf(line_t *l)
{
    return lineGetDestinationAddressContext(l)->proto_tcp ? 0 : 1;
}
static void sendUdpRequest(tunnel_t *t, line_t *l)
{
    tunnelNextUpstreamPayload(t, l, bytes(l, "udp-echo"));
}

static void queueStaleUdpReply(tunnel_t *t, line_t *packet_line)
{
    CHECK(t == wire && tunnelNotified(t, packet_line, false, kNotifyIdle));
    line_t *line = clients[lineGetWID(packet_line)][1];
    CHECK(line && lineCanStartWork(line, source));
    ctp_lstate_t *ls          = lineGetState(line, ctp);
    sbuf_t       *buf         = bufferpoolGetBestFit(lineGetBufferPool(packet_line), 36, 0);
    CHECK(buf != NULL);
    sbufSetLength(buf, 36);
    uint8_t *p = sbufGetMutablePtr(buf);
    memset(p, 0, 36);
    p[0] = 0x45;
    p[8] = 64;
    p[9] = 17;
    PUT_BE16(p + 2, 36);
    memcpy(p + 12, &ls->flow_key.remote_addr_network, 4);
    memcpy(p + 16, &ls->flow_key.local_addr_network, 4);
    PUT_BE16(p + 20, ls->flow_key.remote_port);
    PUT_BE16(p + 22, ls->flow_key.local_port);
    PUT_BE16(p + 24, 16);
    memcpy(p + 28, "stale001", 8);
    CHECK(calcFullPacketChecksum(p, 36));
    // Let CTP capture the old generation on the idle packet line. Its
    // forced owner message must still be waiting when we reuse the tuple.
    tunnelPrevDownstreamPayload(t, packet_line, buf);
    CHECK(! tunnelDispatchHasRunnableEntries(packet_line));
    const uint64_t    old_generation = ls->generation;
    ww_lwip_engine_t *previous;
    CHECK(wwLwipEngineEnter(ls->engine, &previous));
    ctpFlowUnregister(ctp, ls);
    udp_remove(ls->udp_pcb);
    ls->udp_pcb = udp_new_ip_type(IPADDR_TYPE_V4);
    CHECK(ls->udp_pcb != NULL);
    ip_addr_t local, remote;
    IP_SET_TYPE_VAL(local, IPADDR_TYPE_V4);
    local.u_addr.ip4.addr = ls->flow_key.local_addr_network;
    IP_SET_TYPE_VAL(remote, IPADDR_TYPE_V4);
    remote.u_addr.ip4.addr = ls->flow_key.remote_addr_network;
    CHECK(udp_bind_netif_checked(ls->udp_pcb, &ls->netif_ctx->netif) == ERR_OK);
    CHECK(udp_bind(ls->udp_pcb, &local, ls->flow_key.local_port) == ERR_OK);
    CHECK(udp_connect(ls->udp_pcb, &remote, ls->flow_key.remote_port) == ERR_OK);
    CHECK(ctpFlowRegister(ctp, ls, ls->udp_pcb, IP_PROTO_UDP));
    CHECK(ls->generation != old_generation);
    udp_recv(ls->udp_pcb, ctpUdpRecvCallback, ls);
    wwLwipEngineLeave(ls->engine, previous);
    CHECK(lineScheduleTask(line, sendUdpRequest, source, NULL) == kLineTaskSubmitAcceptedAsync);
}

static void sourceEst(tunnel_t *t, line_t *l)
{
    CHECK(t == source && wwLwipEngineCurrent() == NULL && currentThreadOwnsWorker(lineGetWID(l)));
    ++established[lineGetWID(l)];
    if (protocolOf(l) == 1)
        CHECK(tunnelNotifyIdle(wire, tunnelchainGetWorkerPacketLine(chain, lineGetWID(l)), false, false));
    else
        tunnelNextUpstreamPayload(t, l, bytes(l, "tcp-echo"));
}

static void udpLengthMatrix(line_t *line)
{
    const wid_t   wid         = lineGetWID(line);
    ctp_lstate_t *ls          = lineGetState(line, ctp);
    line_t       *packet_line = tunnelchainGetWorkerPacketLine(chain, wid);
    CHECK(ls->flow_registered && ls->udp_pcb != NULL);
    udp_length_started[wid]    = true;
    udp_length_generation[wid] = ls->generation;
    for (unsigned input = 0; input < kUdpLengthInputs; ++input)
    {
        const udp_length_case_t *row    = &udp_length_cases[input / 2];
        const unsigned           length = 20 + row->available;
        sbuf_t                  *buf    = bufferpoolGetBestFit(lineGetBufferPool(packet_line), length, 0);
        CHECK(buf != NULL);
        sbufSetLength(buf, length);
        uint8_t *p = sbufGetMutablePtr(buf);
        memset(p, 0, length);
        p[0] = 0x45;
        p[8] = 64;
        p[9] = 17;
        PUT_BE16(p + 2, length);
        memcpy(p + 12, &ls->flow_key.remote_addr_network, 4);
        memcpy(p + 16, &ls->flow_key.local_addr_network, 4);
        PUT_BE16(p + 20, ls->flow_key.remote_port);
        PUT_BE16(p + 22, ls->flow_key.local_port);
        PUT_BE16(p + 24, row->available);
        memcpy(p + 28, udp_length_payload, row->available - 8);
        CHECK(calcFullPacketChecksum(p, length));
        udpLengthSetHeader(p, input);
        tunnelPrevDownstreamPayload(wire, packet_line, buf);
        CHECK(lineIsAlive(packet_line));
        CHECK(ls->flow_registered && ls->generation == udp_length_generation[wid]);
    }
}

static input_result_t sourcePayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    CHECK(t == source && wwLwipEngineCurrent() == NULL && currentThreadOwnsWorker(lineGetWID(l)));
    unsigned    proto = protocolOf(l);
    const wid_t wid   = lineGetWID(l);
    if (proto == 1 && udp_length_started[wid])
    {
        unsigned expected_input = 0;
        unsigned delivery       = 0;
        for (; expected_input < kUdpLengthInputs; ++expected_input)
            if (udp_length_cases[expected_input / 2].delivered >= 0 && delivery++ == udp_length_received[wid])
                break;
        CHECK(expected_input < kUdpLengthInputs);
        const udp_length_case_t *row = &udp_length_cases[expected_input / 2];
        CHECK(sbufGetLength(buf) == (unsigned) row->delivered);
        CHECK(memcmp(sbufGetRawPtr(buf), udp_length_payload, (unsigned) row->delivered) == 0);
        ++udp_length_received[wid];
        ctp_lstate_t *ls = lineGetState(l, ctp);
        CHECK(ls->flow_registered && ls->generation == udp_length_generation[wid]);
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    CHECK(sbufGetLength(buf) == 8);
    CHECK(memcmp(sbufGetRawPtr(buf), proto == 0 ? "tcp-echo" : "udp-echo", 8) == 0);
    ++received[lineGetWID(l)][proto];
    lineReuseBuffer(l, buf);
    if (proto == 0)
        closeClient(lineGetWID(l), proto);
    else
        udpLengthMatrix(l);
    return kInputReady;
}
static void sourceFinish(tunnel_t *t, line_t *l)
{
    CHECK(t == source);
    clients[lineGetWID(l)][protocolOf(l)] = NULL;
}
static void echoInit(tunnel_t *t, line_t *l)
{
    CHECK(wwLwipEngineCurrent() == NULL);
    tunnelPrevDownstreamEst(t, l);
}
static input_result_t echoPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    CHECK(wwLwipEngineCurrent() == NULL);
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
static void absorb(tunnel_t *t, line_t *l)
{
    (void) t;
    (void) l;
}
static void wireInit(tunnel_t *t, line_t *l)
{
    const wid_t wid = lineGetWID(l);
    CHECK(t == wire && lineIsOnCurrentWorker(l) && l == tunnelchainGetWorkerPacketLine(chain, wid));
    CHECK(! packet_initialized[wid]);
    packet_initialized[wid] = true;
}
static input_result_t wireUp(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    CHECK(wwLwipEngineCurrent() == NULL);
    const uint8_t *p   = sbufGetRawPtr(buf);
    ctp_flow_key_t key = {0};
    memcpy(&key.local_addr_network, p + 12, 4);
    memcpy(&key.remote_addr_network, p + 16, 4);
    unsigned h      = (p[0] & 15) * 4;
    key.local_port  = GET_BE16(p + h);
    key.remote_port = GET_BE16(p + h + 2);
    key.protocol    = p[9];
    wid_t    owner;
    uint64_t generation;
    CHECK(ctpFlowLookup(ctp, &key, &owner, &generation));
    wid_t hashed;
    CHECK(deviceFlowAffineWID(p, sbufGetLength(buf), &hashed));
    CHECK(hashed == lineGetWID(l));
    if (owner == 0 && hashed != owner)
        ++routed_other[key.protocol == 6 ? 0 : 1];
    tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}
static input_result_t wireDown(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    CHECK(wwLwipEngineCurrent() == NULL);
    const wid_t    wid    = lineGetWID(l);
    uint8_t       *packet = sbufGetMutablePtr(buf);
    const unsigned proto  = packet[9] == IP_PROTO_TCP ? 0 : 1;
    CHECK(! sbufGetRecalculateChecksum(buf));
    ++return_packets[wid][proto];
    if (GET_BE16(packet + 22) == local_ports[0][proto])
    {
        packet[10] ^= 1;
        packet[proto == 0 ? 36 : 26] ^= 1;
        CHECK(inet_chksum(packet, 20) != 0);
        sbufSetRecalculateChecksum(buf, true);
        ++requested_returns[wid][proto];
    }
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
static uint16_t chooseRemotePort(unsigned proto, uint16_t local)
{
    uint8_t p[40] = {0x45};
    PUT_BE16(p + 2, sizeof(p));
    p[9]  = proto == 0 ? 6 : 17;
    p[12] = 10;
    p[13] = 90;
    p[15] = 1;
    p[16] = 10;
    p[17] = 90;
    p[19] = 2;
    PUT_BE16(p + 20, local);
    for (uint32_t port = 10000; port < 60000; ++port)
    {
        PUT_BE16(p + 22, port);
        wid_t wid;
        CHECK(deviceFlowAffineWID(p, sizeof(p), &wid));
        if (wid == 1)
            return (uint16_t) port;
    }
    CHECK(false);
    return 0;
}
static void finishTimer(wtimer_t *timer)
{
    wid_t wid = getLoopWorkerWID(weventGetLoop(timer));
    CHECK(established[wid] == 2 && received[wid][0] == 1 && received[wid][1] == 1);
    CHECK(udp_length_started[wid] && udp_length_received[wid] == kUdpLengthDeliveries);
    ctp_tstate_t *ts = tunnelGetState(ctp);
    mutexLock(&ts->handoff_budget->lock);
    CHECK(ts->handoff_budget->bytes == 0 && ts->handoff_budget->entries == 0);
    mutexUnlock(&ts->handoff_budget->lock);
    atomicStoreExplicit(&finished[wid], true, memory_order_release);
    if (wid == 0 && ! atomicLoadExplicit(&finished[1], memory_order_acquire))
    {
        CHECK(wtimerReset(timer, 10));
        return;
    }
    CHECK((wid == 0 ? workerInstallApplicationQuiesceRequest(getWorker(wid))
                    : workerRequestQuiesceResult(getWorker(wid))) != kWorkerQuiesceRequestUnavailable);
}
static void openClients(wid_t wid)
{
    ip_addr_t remote;
    IP_ADDR4(&remote, 10, 90, 0, 2);
    for (unsigned proto = 0; proto < 2; ++proto)
    {
        line_t *l           = lineCreateForTunnel(source, wid);
        clients[wid][proto] = l;
        addresscontextSetIpPortProtocol(
            lineGetDestinationAddressContext(l), &remote, ports[proto], proto == 0 ? 6 : 17);
        CHECK(lineCallWithRef(l, tunnelNextUpstreamInit, source));
        CHECK(lineCanStartWork(l, source));
        ctp_lstate_t *ls = lineGetState(l, ctp);
        CHECK(ls->flow_registered && ls->engine == wwLwipRuntimeGet(wid));
        if (proto == 0)
        {
            ww_lwip_engine_t *previous;
            CHECK(wwLwipEngineEnter(ls->engine, &previous));
            CHECK(ls->tcp_pcb != NULL && tcp_get_congestion_control(ls->tcp_pcb) == TCP_CC_CLASSIC);
            wwLwipEngineLeave(ls->engine, previous);
        }
        local_ports[wid][proto] = ls->flow_key.local_port;
        if (wid == 0)
            CHECK(ls->flow_key.local_port == expected_local[proto]);
    }
}
static void setup(void *worker_ptr, void *a, void *b, void *c)
{
    (void) a;
    (void) b;
    (void) c;
    wid_t         wid = ((worker_t *) worker_ptr)->wid;
    ctp_tstate_t *ts  = tunnelGetState(ctp);
    CHECK(packet_initialized[wid]);
    reserve_bytes[wid] = ctpDrainBudgetReserve(ts, kCtpMaxDrainBytesTotal / 2 + 1);
    rendezvous();
    CHECK(reserve_bytes[0] != reserve_bytes[1]);
    rendezvous();
    if (reserve_bytes[wid])
        ctpDrainBudgetRelease(ts, kCtpMaxDrainBytesTotal / 2 + 1);
    rendezvous();
    while (ctpDrainBudgetReserve(ts, 0))
        ++reserved_count[wid];
    rendezvous();
    CHECK(reserved_count[0] + reserved_count[1] == kCtpMaxDrains);
    rendezvous();
    for (unsigned i = 0; i < reserved_count[wid]; ++i)
        ctpDrainBudgetRelease(ts, 0);
    rendezvous();
    CHECK(wwLwipRuntimeGet(wid));
    rendezvous();
    if (wid == 0)
        openClients(wid);
    rendezvous();
    if (wid == 1)
        openClients(wid);
    rendezvous();
    CHECK(wtimerAdd(getWorkerLoop(wid), finishTimer, 1200, 1));
}
int main(void)
{
    testCaseSet("lwip_ctp_roundtrip_test");
    static char            off[]        = "OFF";
    ww_construction_data_t data         = {0};
    data.workers_count                  = 2;
    data.ram_profile                    = kRamProfileM1Memory;
    data.mtu_size                       = 1500;
    data.internal_logger_data.log_level = off;
    data.core_logger_data.log_level     = off;
    data.network_logger_data.log_level  = off;
    data.dns_logger_data.log_level      = off;
    CHECK(wwStartupSucceeded(createGlobalState(data)));
    initTcpIpStack();
    CHECK(GSTATE.flag_lwip_initialized);
    CHECK(pthread_barrier_init(&barrier, NULL, 2) == 0);
    for (unsigned proto = 0; proto < 2; ++proto)
    {
        uint16_t p = wwLwipPortAllocate((ww_lwip_transport_t) proto, 49152, 49159);
        CHECK(p);
        expected_local[proto] = p == 49159 ? 49152 : p + 1;
        wwLwipPortRelease((ww_lwip_transport_t) proto, &p);
        ports[proto] = chooseRemotePort(proto, expected_local[proto]);
    }
    static char ctp_name[] = "ctp", ptc_name[] = "ptc", ctp_type[] = "ConnectionToPackets";
    ctp_node = (node_t) {
        .name = ctp_name, .type = ctp_type, .node_settings_json = cJSON_Parse("{\"source-ipv4\":\"10.90.0.1\"}")};
    CHECK(cJSON_AddStringToObject(ctp_node.node_settings_json, "tcp-congestion-control", "classic") != NULL);
    ctp = ctpTunnelCreate(&ctp_node);
    CHECK(ctp);
    CHECK(((ctp_tstate_t *) tunnelGetState(ctp))->pending_delivery_headroom == 4U * 1024U * 1024U);
    cJSON_Delete(ctp_node.node_settings_json);
    ctp_node.node_settings_json = NULL;
    ptc_node                    = nodePacketsToConnectionGet();
    ptc_node.name               = ptc_name;
    ptc                         = ptc_node.createHandle(&ptc_node);
    CHECK(ptc);
    resolver = ((ctp_tstate_t *) tunnelGetState(ctp))->domain_resolver.instance;
    CHECK(resolver);
    source = tunnelCreate(NULL, 0, 0);
    wire   = tunnelCreate(NULL, 0, 0);
    echo   = tunnelCreate(NULL, 0, 0);
    CHECK(source && wire && echo);
    source->fnEstD     = sourceEst;
    source->fnPayloadD = sourcePayload;
    source->fnFinishD  = sourceFinish;
    wire->fnInitU      = wireInit;
    wire->fnPayloadU   = wireUp;
    wire->fnPayloadD   = wireDown;
    wire->onProtocolProgress = queueStaleUdpReply;
    echo->fnInitU      = echoInit;
    echo->fnPayloadU   = echoPayload;
    echo->fnFinishU    = absorb;
    tunnelBind(source, resolver);
    tunnelBind(resolver, ctp);
    tunnelBind(ctp, wire);
    tunnelBind(wire, ptc);
    tunnelBind(ptc, echo);
    tunnel_t *nodes[] = {source, resolver, ctp, wire, ptc, echo};
    chain             = twfChainCreateForWorkers(nodes, 6, true, 2);
    // A producer can be earlier than CTP in the start traversal. Its first
    // worker message must still follow CTP's packet Init on that worker.
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    ctp->onPrepare(ctp);
    CHECK(! startupFailurePending());
    CHECK(! ctpTunnelAccepting(ctp));
    ptc->onStart(ptc);
    for (wid_t i = 0; i < 2; ++i)
        CHECK(sendWorkerMessageForceQueueWithCleanup(i, setup, NULL, NULL, NULL, NULL) == kWorkerMessageSubmitAccepted);
    ctp->onStart(ctp);
    CHECK(wwStartupSucceeded(wwStartupContextEnd(&startup)));
    CHECK(applicationShutdownCommitRuntime());
    CHECK(wloopRun(getWorkerLoop(0)) == kWLoopRunQuiesced);
    ctp->onQuiesceRequest(ctp);
    ptc->onQuiesceRequest(ptc);
    workerPerformQuiesce(getWorker(0));
    CHECK(workerWaitForPhase(getWorker(1), kWorkerLifecycleQuiesced, 5000));
    CHECK(routed_other[0] > 0 && routed_other[1] > 0);
    for (unsigned proto = 0; proto < 2; ++proto)
    {
        const unsigned requested = requested_returns[0][proto] + requested_returns[1][proto];
        const unsigned returned  = return_packets[0][proto] + return_packets[1][proto];
        CHECK(requested > 0 && returned > requested);
    }
    CHECK(local_ports[0][0] != local_ports[1][0] && local_ports[0][1] != local_ports[1][1]);
    ctp->onQuiesceWait(ctp);
    ptc->onQuiesceWait(ptc);
    for (wid_t i = 0; i < 2; ++i)
        CHECK(workerRequestDrain(getWorker(i)));
    workerPerformDrain(getWorker(0));
    CHECK(workerWaitForPhase(getWorker(1), kWorkerLifecycleDrained, 5000));
    ctp_tstate_t *state = tunnelGetState(ctp);
    CHECK(state->handoff_budget->output_floor != 0);
    ctp->onStop(ctp);
    CHECK(state->handoff_budget == NULL);
    ptc->onStop(ptc);
    for (wid_t i = 0; i < 2; ++i)
        CHECK(workerRequestTeardown(getWorker(i)));
    workerPerformTeardown(getWorker(0));
    CHECK(workerWaitForPhase(getWorker(1), kWorkerLifecycleExited, 5000));
    CHECK(workerJoin(getWorker(1)));
    CHECK(wwLwipShutdown());
    GSTATE.flag_lwip_initialized = 0;
    tunnelchainDestroy(chain);
    ctp->onDestroy(ctp, wwLifecycleProcessShutdown());
    ptc->onDestroy(ptc, wwLifecycleProcessShutdown());
    tunnelDestroy(source);
    tunnelDestroy(wire);
    tunnelDestroy(echo);
    memoryFree(ptc_node.type);
    CHECK(pthread_barrier_destroy(&barrier) == 0);
    destroyGlobalState();
    puts("CTP/PTC raw multiworker TCP/UDP roundtrip, owner/hash mismatch, shared drains and both stop orders passed");
    return 0;
}
