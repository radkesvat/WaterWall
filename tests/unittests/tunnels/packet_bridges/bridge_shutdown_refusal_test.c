/*
 * Covers: final-turn bridge admission and refusal after the worker-message gate closes.
 * Setup: two runtime event workers, production worker-message admission and shutdown
 * arbitration, real TCP callbacks and CTP UDP Init through DomainResolver preparation,
 * and a bounded linker pause before the real scheduler.
 * Checks: a request alone admits final-turn work, accepted success stays 0, an initial
 * terminal refusal selects 1, and owner
 * drain releases each PCB, retained buffer, registry obligation and normal line once.
 * CTest: waterwall.connectiontopackets_shutdown_refusal_unit;
 * waterwall.packetstoconnection_shutdown_refusal_unit
 */
#if TEST_CONNECTION_TO_PACKETS
#include "ConnectionToPackets/structure.h"
#else
#include "PacketsToConnection/structure.h"
#endif
#include "bridge_task.h"
#include "engine_runtime.h"
#include "fixtures/managed_lines.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/stats.h"
#include "test_assert.h"
#include "worker_messages.h"

#include <errno.h>
#include <pthread.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_QUICK_EXIT, condition, message)

enum
{
    kOwner          = 1,
    kTimeoutSeconds = 10
};

static tunnel_t       *bridge, *source, *next;
static tunnel_chain_t *chain;
static line_t         *normal_line;
static sbuf_t         *retained_buffer;
static pthread_mutex_t pause_mutex     = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  pause_condition = PTHREAD_COND_INITIALIZER;
static bool            paused, released;
static bool              udp_init_scenario, refuse_submission;
static atomic_bool     callback_returned;
static unsigned        submissions, buffer_releases, owner_settlements, neighbor_finishes;
static uint32_t        pcb_baseline;
static ww_lwip_engine_t *owner_engine;

static uint32_t pcbUsed(void);

static struct timespec deadline(void)
{
    struct timespec result;
    require(clock_gettime(CLOCK_REALTIME, &result) == 0, "clock_gettime failed");
    result.tv_sec += kTimeoutSeconds;
    return result;
}

static void waitFor(bool *condition, const char *message)
{
    const struct timespec end = deadline();
    while (! *condition)
    {
        const int result = pthread_cond_timedwait(&pause_condition, &pause_mutex, &end);
        require(result == 0 || result == EINTR, message);
    }
}

line_task_submit_result_e __real_lineScheduleTask(line_t *, LineTaskFnNoBuf, tunnel_t *, LineTaskCancelFn);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *, LineTaskFnNoBuf, tunnel_t *, LineTaskCancelFn);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn cancel)
{
    require(line == normal_line && t == bridge && cancel == NULL, "unexpected scheduled control");
#if TEST_CONNECTION_TO_PACKETS
    require(task == ctpEstablishedTask, "CTP did not submit its Established notification");
#else
    require(task == ptcCloseLineTask, "PTC did not submit its peer-FIN reconciliation");
#endif
    require(currentThreadOwnsWorker(kOwner), "required control did not originate on its real owner worker");
#if TEST_CONNECTION_TO_PACKETS
    if (udp_init_scenario)
    {
        ctp_lstate_t *ls    = lineGetState(line, t);
        ctp_tstate_t *state = tunnelGetState(t);
        require(wwLwipEngineCurrent() == NULL, "UDP Init scheduled Established inside an engine scope");
        require(ls->kind == kCtpLineKindUdp && ls->udp_pcb != NULL && ls->connected && ls->flow_registered &&
                    ls->generation != 0 && ctp_flow_map_t_size(&state->flows) == 1,
                "UDP Init did not publish one connected flow before scheduling Established");
        ww_lwip_engine_t *previous;
        require(wwLwipEngineEnter(ls->engine, &previous), "UDP owner engine entry failed");
        require(pcbUsed() == pcb_baseline + 1, "UDP Init did not allocate exactly one PCB");
        wwLwipEngineLeave(ls->engine, previous);
    }
    else
#endif
        require(wwLwipEngineCurrent() != NULL, "TCP control did not originate inside its real owner engine");
    require(pthread_mutex_lock(&pause_mutex) == 0, "pause lock failed");
    paused = true;
    require(pthread_cond_broadcast(&pause_condition) == 0, "pause publication failed");
    waitFor(&released, "coordinator did not release the owner callback");
    require(pthread_mutex_unlock(&pause_mutex) == 0, "pause unlock failed");
    require(atomicLoadExplicit(&getWorker(kOwner)->message_admission_open, memory_order_acquire) == ! refuse_submission,
            "worker-message gate did not match the submission scenario");
    const line_task_submit_result_e result = __real_lineScheduleTask(line, task, t, cancel);
    require(result == (refuse_submission ? kLineTaskSubmitRejectedSettled : kLineTaskSubmitAcceptedAsync),
            "real scheduler did not honor the final-turn admission gate");
    ++submissions;
    return result;
}

void __real_bufferpoolReuseBuffer(buffer_pool_t *, sbuf_t *);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *, sbuf_t *);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *buffer)
{
    if (buffer == retained_buffer)
    {
        require(currentThreadOwnsWorker(kOwner) && pool == getWorkerBufferPool(kOwner),
                "retained bridge buffer settled outside its owner pool");
        require(++buffer_releases == 1, "retained bridge buffer settled twice");
    }
    __real_bufferpoolReuseBuffer(pool, buffer);
}

static uint32_t pcbUsed(void)
{
    const unsigned pool = udp_init_scenario ? MEMP_UDP_PCB : MEMP_TCP_PCB;
    require(wwLwipEngineCurrent() != NULL && lwip_stats.memp[pool] != NULL, "PCB statistics require the owner engine");
    return (uint32_t) lwip_stats.memp[pool]->used;
}

static void finished(tunnel_t *t, line_t *line)
{
    require(line == normal_line && currentThreadOwnsWorker(kOwner), "unexpected neighbor Finish");
#if TEST_CONNECTION_TO_PACKETS
    discard t;
    require(false, "CTP reflected source Finish while draining its borrowed line");
#else
    require(t == next, "PTC finished the wrong neighbor");
    ++neighbor_finishes;
#endif
}

void __real_nodemanagerStopWorkerResources(wid_t, const ww_lifecycle_context_t *);
void __wrap_nodemanagerStopWorkerResources(wid_t, const ww_lifecycle_context_t *);
void __wrap_nodemanagerStopWorkerResources(wid_t wid, const ww_lifecycle_context_t *context)
{
#if TEST_CONNECTION_TO_PACKETS
    ctpTunnelOnWorkerStop(bridge, wid, context);
#else
    ptcTunnelOnWorkerStop(bridge, wid, context);
#endif
    if (wid == kOwner)
    {
        require(atomicLoadExplicit(&callback_returned, memory_order_acquire), "drain raced the held callback");
#if TEST_CONNECTION_TO_PACKETS
        ctp_tstate_t *state = tunnelGetState(bridge);
        ctp_lstate_t *ls    = lineGetState(normal_line, bridge);
        require(state->terminal_lines[wid] == NULL && ctp_flow_map_t_size(&state->flows) == 0,
                "CTP owner drain retained terminal or flow registration");
        if (! udp_init_scenario)
        {
            // Worker drain cancels WW-retained TCP input before node
            // cleanup, even if the final control submission succeeded.
            require(! lineIsAlive(normal_line) && normal_line->aborting && lineInputCost(normal_line, true).charge == 0,
                    "worker drain left required TCP input or reported an ordinary Finish");
        }
        else
        {
            require(lineIsAlive(normal_line) && ls->tunnel == bridge && ls->tcp_pcb == NULL,
                    "CTP owner drain did not preserve source-owned normal line state");
            require(! tunnelInputHasItem(bridge, normal_line, true), "UDP Init unexpectedly retained input");
            tunnelFailLine(source, normal_line);
        }
        require(neighbor_finishes == 0, "CTP reflected a Finish during source settlement");
        require(state->active_lines[wid] == NULL, "source Finish retained CTP inventory");
#else
        ptc_tstate_t *state = tunnelGetState(bridge);
        require(state->owned_lines[wid] == NULL, "PTC owner drain retained its normal line");
        require(neighbor_finishes == 0, "PTC owner drain reported an ordinary Finish after Stop");
#endif
        ww_lwip_engine_t *engine = owner_engine, *previous;
        require(engine != NULL && wwLwipEngineEnter(engine, &previous), "drain owner engine unavailable");
        require(pcbUsed() == pcb_baseline, "owner drain did not settle the accepted or refused PCB exactly once");
        wwLwipEngineLeave(engine, previous);
        owner_engine = NULL;
        require(! lineIsAlive(normal_line), "normal line remained logically alive after owner settlement");
        const uint8_t *bytes = lineGetState(normal_line, bridge);
        for (size_t i = 0; i < bridge->lstate_size; ++i)
            require(bytes[i] == 0, "owner settlement retained bridge line state");
        require(atomicLoadU32Relaxed(&normal_line->allocation_refs) == 1, "owner settlement leaked a line reference");
        require(buffer_releases == (udp_init_scenario ? 0 : 1),
                "owner settlement did not release retained buffer once");
        lineUnref(normal_line);
        normal_line = NULL;
        ++owner_settlements;
    }
    require(lineIsAlive(tunnelchainGetWorkerPacketLine(chain, wid)), "owner drain destroyed a packet line");
    __real_nodemanagerStopWorkerResources(wid, context);
}

static void ownerCallback(void *worker, void *a, void *b, void *c)
{
    discard worker;
    discard a;
    discard b;
    discard c;
    require(currentThreadOwnsWorker(kOwner), "callback dispatched on wrong runtime worker");
    ww_lwip_engine_t *engine = wwLwipRuntimeGet(kOwner), *previous;
    require(engine != NULL && wwLwipEngineEnter(engine, &previous), "runtime owner engine unavailable");
    owner_engine = engine; /* Runtime keeps this cleanup handle alive through owner drain. */
    pcb_baseline = pcbUsed();
#if TEST_CONNECTION_TO_PACKETS
    if (udp_init_scenario)
    {
        /* Init acquires its engine scope itself, then schedules outside it. */
        wwLwipEngineLeave(engine, previous);
        normal_line = lineCreateForTunnel(source, kOwner);
        require(normal_line != NULL, "UDP normal line creation failed");
        lineRef(normal_line); /* Fixture reference survives source-owned destruction. */
        address_context_t *destination = lineGetDestinationAddressContext(normal_line);
        require(addresscontextSetIpAddress(destination, "198.51.100.20"), "UDP destination setup failed");
        addresscontextSetPort(destination, 53);
        addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
        tunnelNextUpstreamInit(source, normal_line);
        ctp_lstate_t *ls    = lineGetState(normal_line, bridge);
        ctp_tstate_t *state = tunnelGetState(bridge);
        require(ls->tunnel == bridge && ls->kind == kCtpLineKindUdp && ! ls->terminal_pending &&
                    ! tunnelWakePending(&ls->connect_timer) && (ls->udp_pcb != NULL) == ! refuse_submission &&
                    ls->flow_registered == ! refuse_submission,
                "UDP admission did not retain or settle its PCB and registration");
        require(state->active_lines[kOwner] == ls && state->terminal_lines[kOwner] == NULL &&
                    ctp_flow_map_t_size(&state->flows) == (refuse_submission ? 0U : 1U),
                "UDP admission lost its borrowed inventory or retained an unexpected flow");
        require(! tunnelIsEnabledForLine(state->domain_resolver_tunnel, normal_line),
                "DomainResolver did not settle its preparation state after UDP Init");
        require(wwLwipEngineEnter(engine, &previous), "UDP owner engine reentry failed");
        require(pcbUsed() == pcb_baseline + (refuse_submission ? 0U : 1U),
                "UDP admission did not retain or release exactly one PCB");
        wwLwipEngineLeave(engine, previous);
        require(lineIsAlive(normal_line) && lineIsAlive(tunnelchainGetWorkerPacketLine(chain, kOwner)),
                "UDP refusal destroyed a normal or packet line before source drain");
        atomicStoreExplicit(&callback_returned, true, memory_order_release);
        return;
    }
#endif
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    require(pcb != NULL && pcbUsed() == pcb_baseline + 1, "PCB allocation did not charge once");
    pcb->state = ESTABLISHED;
    TCP_REG_ACTIVE(pcb);
#if TEST_CONNECTION_TO_PACKETS
    normal_line = lineCreateForTunnel(source, kOwner);
    wwLwipEngineLeave(engine, previous);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(normal_line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(source, normal_line);
    require(wwLwipEngineEnter(engine, &previous), "owner engine unavailable after carrier Init");
#else
    normal_line = lineCreateForTunnel(bridge, kOwner);
#endif
    require(normal_line != NULL, "normal line creation failed");
    lineRef(normal_line); /* Fixture reference survives logical destruction. */
    retained_buffer = bufferpoolGetSmallBuffer(lineGetBufferPool(normal_line));
    sbufSetLength(retained_buffer, 19);
#if TEST_CONNECTION_TO_PACKETS
    ctp_lstate_t *ls = lineGetState(normal_line, bridge);
    ls->engine   = engine;
    ls->tcp_pcb  = pcb;
    ls->flow_key = (ctp_flow_key_t) {.local_port = 40001, .remote_port = 80, .protocol = IP_PROTO_TCP};
    require(ctpFlowRegister(bridge, ls, pcb, IP_PROTO_TCP), "CTP flow registration failed");
    wwLwipEngineLeave(engine, previous);
    tunnelNextUpstreamPayload(source, normal_line, retained_buffer);
    require(tunnelInputBytes(bridge, normal_line, true) == 19, "CTP retained-buffer setup failed");
    require(wwLwipEngineEnter(engine, &previous), "owner engine unavailable after carrier Payload");
    tcp_arg(pcb, ls);
    tcp_recv(pcb, ctpTcpRecvCallback);
    tcp_sent(pcb, ctpTcpSentCallback);
    tcp_err(pcb, ctpTcpErrorCallback);
    pcb->connected     = ctpTcpConnectedCallback;
    const err_t result = pcb->connected(pcb->callback_arg, pcb, ERR_OK);
    require((ls->tcp_pcb != NULL) == ! refuse_submission && ls->flow_registered == ! refuse_submission &&
                ls->terminal_pending == refuse_submission,
            "CTP admission did not retain or detach its producer and terminal work");
    require(! ls->write_poll_armed && ! ls->write_retry_queued, "CTP callback retained poll/retry work");
    ctp_tstate_t *state = tunnelGetState(bridge);
    require(state->terminal_lines[kOwner] == (refuse_submission ? normal_line : NULL) &&
                ctp_flow_map_t_size(&state->flows) == (refuse_submission ? 0U : 1U),
            "CTP terminal registry or exact-flow lifetime is incorrect");
#else
    ptc_lstate_t *ls = lineGetState(normal_line, bridge);
    ptcLinestateInitialize(ls, bridge, normal_line, kPtcLineKindTcp, pcb);
    pcb->snd_buf = 0;
    wwLwipEngineLeave(engine, previous);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(normal_line), IP_PROTO_TCP);
    runBridgeTask(bridge, normal_line, ptcOpenLineTask);
    require(tunnelCanSend(bridge, normal_line, true), "service Init refused");
    tunnelPrevDownstreamPayload(next, normal_line, retained_buffer);
    require(tunnelInputBytes(bridge, normal_line, false) == 19 && ls->pending_bytes == 19 && ls->write_poll_armed,
            "PTC retained-buffer setup failed");
    require(wwLwipEngineEnter(engine, &previous), "owner engine unavailable after service Payload");
    tcp_arg(pcb, ls);
    tcp_recv(pcb, lwipThreadPtcTcpRecvCallback);
    tcp_sent(pcb, ptcTcpSendCompleteCallback);
    tcp_err(pcb, lwipThreadPtcTcpConnectionErrorCallback);
    const err_t result = pcb->recv(pcb->callback_arg, pcb, NULL, ERR_OK);
    require((ls->tcp_pcb != NULL) == ! refuse_submission && ls->terminal_required == refuse_submission &&
                ls->write_poll_armed == ! refuse_submission && ! ls->write_retry_queued,
            "PTC admission did not retain or detach its producer and terminal work");
    ptc_tstate_t *state = tunnelGetState(bridge);
    require(state->owned_lines[kOwner] == normal_line, "PTC refusal lost its owner inventory");
#endif
    require(result == (refuse_submission ? ERR_ABRT : ERR_OK) &&
                pcbUsed() == pcb_baseline + (refuse_submission ? 0U : 1U),
            "callback admission result or PCB lifetime was incorrect");
    require(lineIsAlive(normal_line) && lineIsAlive(tunnelchainGetWorkerPacketLine(chain, kOwner)),
            "protocol callback destroyed a normal or packet line before owner drain");
    wwLwipEngineLeave(engine, previous);
    atomicStoreExplicit(&callback_returned, true, memory_order_release);
}

static void initFixtureTcp(tunnel_t *t, line_t *l)
{
    require(wwLwipEngineCurrent() == NULL, "a normal Init ran inside the engine");
#if TEST_CONNECTION_TO_PACKETS
    ctpLinestateInitialize(lineGetState(l, t), t, l, kCtpLineKindTcp);
#else
    require(t == next && l == normal_line, "unexpected service Init");
#endif
}

static void setupBridge(void)
{
    source = tunnelCreate(NULL, 0, 0);
    next   = tunnelCreate(NULL, 0, 0);
    require(source != NULL && next != NULL, "neighbor creation failed");
#if TEST_CONNECTION_TO_PACKETS
    bridge = tunnelCreate(NULL, sizeof(ctp_tstate_t), sizeof(ctp_lstate_t));
    require(bridge != NULL, "CTP fixture construction failed");
    bridge->onLineCleanup = ctpCleanupLine;
    bridge->fnFinishU   = ctpTunnelUpstreamFinish;
    bridge->fnInitU     = udp_init_scenario ? ctpTunnelUpstreamInit : initFixtureTcp;
    bridge->fnPayloadU       = ctpTunnelUpstreamPayload;
    ctp_tstate_t *state = tunnelGetState(bridge);
    state->max_pending_bytes = kCtpDefaultMaxPendingBytes;
    require(ctpFlowRegistryInitialize(state), "CTP registry initialization failed");
    state->netifs_count   = 2;
    state->netifs         = memoryAllocateZero(2 * sizeof(*state->netifs));
    state->active_lines   = memoryAllocateZero(2 * sizeof(*state->active_lines));
    state->terminal_lines = memoryAllocateZero(2 * sizeof(*state->terminal_lines));
    atomic_init(&state->stopping, false);
    atomic_init(&state->fragment_drops, 0);
    if (udp_init_scenario)
    {
        IP4_ADDR(&state->source_ip, 192, 0, 2, 1);
        state->mtu                    = 1500;
        state->domain_strategy        = kDsOnlyIpV4;
        state->domain_resolver_node   = nodeDomainResolverGet();
        state->domain_resolver_tunnel = state->domain_resolver_node.createHandle(&state->domain_resolver_node);
        require(state->domain_resolver_tunnel != NULL, "UDP DomainResolver construction failed");
        domainresolverTunnelUseLineStrategy(state->domain_resolver_tunnel, true);
        domainresolverTunnelSetPrepareHook(state->domain_resolver_tunnel,
                                           bridge,
                                           sizeof(ctp_domain_resolver_lstate_t),
                                           ctpDomainResolverPrepare,
                                           NULL);
        state->domain_resolver_node.instance = state->domain_resolver_tunnel;
    }
    quiescenceGateInit(&state->prev_gate);
    quiescenceGateInit(&state->next_gate);
    quiescenceGateInit(&state->packet_ingress_gate);
    require(quiescenceGateOpen(&state->prev_gate) && quiescenceGateOpen(&state->next_gate) &&
                quiescenceGateOpen(&state->packet_ingress_gate),
            "CTP gate setup failed");
    source->fnFinishD = finished;
#else
    static node_t node = {.type = (char *) "PacketsToConnection"};
    bridge = ptcTunnelCreate(&node);
    require(bridge != NULL, "PTC fixture construction failed");
    ptcTunnelOnStart(bridge);
    next->fnInitU = initFixtureTcp;
    next->fnFinishU = finished;
#endif
    tunnelBind(bridge, next);
#if TEST_CONNECTION_TO_PACKETS
    if (udp_init_scenario)
    {
        tunnel_t *resolver = state->domain_resolver_tunnel;
        tunnelBind(source, resolver);
        tunnelBind(resolver, bridge);
        tunnel_t *path[] = {source, resolver, bridge, next};
        chain            = twfChainCreateForWorkers(path, 4, true, 2);
        return;
    }
#endif
    tunnelBind(source, bridge);
    tunnel_t *path[] = {source, bridge, next};
    chain            = twfChainCreateForWorkers(path, 3, true, 2);
}

static void runScenario(bool accepted_success, bool udp, bool refuse)
{
    alarm(30);
    udp_init_scenario = udp;
    refuse_submission = refuse;
    testCaseSet(! refuse ? (udp ? "pending request permits final-turn UDP Init admission"
                                : "pending request permits final-turn TCP control admission")
                : udp    ? (accepted_success ? "accepted shutdown success then CTP UDP Init refusal"
                                             : "initial CTP UDP Init refusal")
                         : (accepted_success ? "accepted shutdown success then real TCP bridge refusal"
                                             : "initial real TCP bridge refusal"));
    static char            off[]        = "OFF";
    ww_construction_data_t data         = {0};
    data.workers_count                  = 2;
    data.ram_profile                    = 4;
    data.mtu_size                       = 1500;
    data.internal_logger_data.log_level = off;
    data.core_logger_data.log_level     = off;
    data.network_logger_data.log_level  = off;
    data.dns_logger_data.log_level      = off;
    require(wwStartupSucceeded(createGlobalState(data)), "runtime startup failed");
    initTcpIpStack();
    setupBridge();
    require(applicationShutdownCommitRuntime(), "runtime commit failed");
    require(sendWorkerMessageForceQueueWithCleanup(kOwner, ownerCallback, NULL, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "owner callback admission failed");
    atomicStoreExplicit(&GSTATE.workers_run_flag, true, memory_order_release);
    require(pthread_mutex_lock(&pause_mutex) == 0, "coordinator pause lock failed");
    waitFor(&paused, "owner callback did not reach required submission");
    if (accepted_success)
    {
        require(requestProgramShutdown(0), "successful shutdown request was refused");
        require(applicationShutdownWasRequested() && applicationShutdownGetExitCode() == 0,
                "successful shutdown request was not accepted");
    }
    else
        require(! applicationShutdownWasRequested(), "shutdown was accepted before the initial refusal");
#if TEST_CONNECTION_TO_PACKETS
    if (udp_init_scenario)
    {
        /* Close node admission while Init is in flight, before worker admission.
         * The borrowed state must remain until its source drains with Finish. */
        ctpTunnelOnQuiesceRequest(bridge, wwLifecycleProcessShutdown());
    }
#endif
    require(workerRequestQuiesceWithContext(getWorker(kOwner), wwLifecycleProcessShutdown()),
            "production owner quiesce request was unavailable");
    require(atomicLoadExplicit(&getWorker(kOwner)->message_admission_open, memory_order_acquire),
            "request closed message admission during the admitted callback");
    if (refuse_submission)
    {
        workerMessagesCloseAdmission(getWorker(kOwner));
        require(! atomicLoadExplicit(&getWorker(kOwner)->message_admission_open, memory_order_acquire),
                "explicit gate closure did not refuse worker messages");
    }
    released = true;
    require(pthread_cond_broadcast(&pause_condition) == 0, "owner callback release failed");
    require(pthread_mutex_unlock(&pause_mutex) == 0, "coordinator pause unlock failed");
    require(wloopRun(getWorkerLoop(0)) == kWLoopRunQuiesced, "coordinator loop did not quiesce");
    require(workerWaitForPhase(getWorker(kOwner), kWorkerLifecycleQuiesced, 10000), "owner callback did not quiesce");
    const int expected = accepted_success ? 0 : 1;
    require(applicationShutdownGetExitCode() == expected, "terminal refusal changed the selected shutdown status");
#if TEST_CONNECTION_TO_PACKETS
    ctpTunnelOnQuiesceRequest(bridge, wwLifecycleProcessShutdown());
    ctpTunnelOnQuiesceWait(bridge, wwLifecycleProcessShutdown());
#else
    ptcTunnelOnQuiesceRequest(bridge, wwLifecycleProcessShutdown());
    ptcTunnelOnQuiesceWait(bridge, wwLifecycleProcessShutdown());
#endif
    globalstateRunShutdownSequence();
    application_shutdown_snapshot_t final_status;
    require(applicationShutdownBeginFinalizing(&final_status) && final_status.exit_code == expected,
            "owner drain changed the final shutdown status");
    require(submissions == 1 && owner_settlements == 1 && buffer_releases == (udp_init_scenario ? 0 : 1) &&
                normal_line == NULL,
            "shutdown did not settle each bridge obligation exactly once");
    for (wid_t wid = 0; wid < 2; ++wid)
        require(lineIsAlive(tunnelchainGetWorkerPacketLine(chain, wid)), "shutdown destroyed a packet line");
#if TEST_CONNECTION_TO_PACKETS
    ctpTunnelOnStop(bridge, wwLifecycleProcessShutdown());
#else
    ptcTunnelOnStop(bridge, wwLifecycleProcessShutdown());
#endif
    tunnelchainDestroy(chain);
#if TEST_CONNECTION_TO_PACKETS
    ctpTunnelDestroy(bridge, wwLifecycleProcessShutdown());
#else
    ptcTunnelDestroy(bridge, wwLifecycleProcessShutdown());
#endif
    tunnelDestroy(source);
    tunnelDestroy(next);
    destroyGlobalState();
    alarm(0);
}

int main(void)
{
    const unsigned scenarios = TEST_CONNECTION_TO_PACKETS ? 6 : 3;
    for (unsigned scenario = 0; scenario < scenarios; ++scenario)
    {
        const pid_t child = fork();
        require(child >= 0, "scenario fork failed");
        if (child == 0)
        {
            runScenario(scenario % 3 != 1, scenario >= 3, scenario % 3 != 2);
            _Exit(0);
        }
        int status;
        require(waitpid(child, &status, 0) == child, "scenario wait failed");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "shutdown refusal scenario failed");
    }
    puts("real bridge final-turn admission, refusal status and owner settlement passed");
    return 0;
}
