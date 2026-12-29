/*
 * Covers: packetstoconnection schedule rejection; the explicit inputs, callbacks and expected results
 * below define this suite.
 * Cases: caseOwnerRetryRefusalPublishesAndDrainsOwnedLine, caseRefusedFinClearsRoute,
 * caseCreditedDeliveryRefusalRollsBackCreditAndRetainsPbuf, casePendingBudgetAllowsOneReadOfHeadroom,
 * caseResumeWaitsForDeliveryHeadroom, caseScaledSendCapacity, caseSegmentPressure, caseScopeRetirement,
 * casePacketOutput including short pbuf refusal CTest: waterwall.packetstoconnection_schedule_rejection_unit
 */
/* Real PTC callbacks must reconcile refused scheduled work inside their owner
 * engine without losing credit, pbuf, line, or buffer ownership. */

#include "PacketsToConnection/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/lwip/lwip_test_runtime.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "net/tunnel_flow_advanced.h"
#include "tcp_write_peer.h"
#include "wloop_internal.h"

#include "lwip/bridge_limits.h"
#include "lwip/stats.h"
#include "lwip/tcpip.h"

bool __wrap_signalmanagerRequestShutdownPreservingAcceptedStatus(int exit_code);
bool __wrap_signalmanagerRequestShutdownPreservingAcceptedStatus(int exit_code)
{
    return __wrap_requestProgramShutdown(exit_code);
}

typedef enum ptc_submit_expectation_e
{
    kPtcSubmitNone = 0,
    kPtcSubmitControl,
    kPtcSubmitLive,
    kPtcSubmitBufferedDelivery,
    kPtcSubmitPeerFinish,
} ptc_submit_expectation_t;

typedef struct ptc_fixture_s
{
    twf_worker_env_t  env;
    twf_trace_t       trace;
    tunnel_t         *ptc;
    tunnel_t         *next;
    tunnel_chain_t   *chain;
    line_t           *line;
    line_t           *packet_line;
    ww_lwip_engine_t *engine;
} ptc_fixture_t;

static uint32_t                 g_pool_size = 4096;
static ptc_fixture_t           *g_fixture;
static ptc_submit_expectation_t g_submit_expectation;
static uint32_t                 g_schedule_calls;
static uint32_t                 g_buffer_settlements;
static ww_lwip_engine_t        *test_previous;

static void enterEngine(void)
{
    twfRequire(wwLwipEngineEnter(g_fixture->engine, &test_previous), "test engine entry refused");
}
static void leaveEngine(void)
{
    wwLwipEngineLeave(g_fixture->engine, test_previous);
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTaskWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t,
                                                         sbuf_t *buf, LineTaskCancelFn on_cancel);

static uint32_t ptcTcpPcbUsedLocked(void)
{
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "PacketsToConnection read PCB statistics without the owner engine");
    twfRequire(lwip_stats.memp[MEMP_TCP_PCB] != NULL, "lwIP did not publish TCP PCB pool statistics");
    return (uint32_t) lwip_stats.memp[MEMP_TCP_PCB]->used;
}

static uint32_t ptcTcpPcbUsed(void)
{
    enterEngine();
    const uint32_t used = ptcTcpPcbUsedLocked();
    leaveEngine();
    return used;
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    if (g_submit_expectation == kPtcSubmitLive)
        return __real_lineScheduleTask(line, task, t, on_cancel);
    ptc_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL &&
                   (g_submit_expectation == kPtcSubmitControl || g_submit_expectation == kPtcSubmitPeerFinish ||
                    g_submit_expectation == kPtcSubmitBufferedDelivery),
               "PacketsToConnection submitted an unexpected no-buffer task");
    twfRequire(line == fixture->line && t == fixture->ptc &&
                   (g_submit_expectation == kPtcSubmitBufferedDelivery ||
                    task == (g_submit_expectation == kPtcSubmitPeerFinish ? ptcCloseLineTask : ptcWriteRetryTask)),
               "PacketsToConnection submitted the wrong control task");
    twfRequire(on_cancel == NULL, "PacketsToConnection requested lock-reentrant cancellation notification");
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "PacketsToConnection control submission did not hold the owner engine");
    twfRequire(lineIsOnCurrentWorker(line),
               "PacketsToConnection control refusal did not originate from its owner engine");
    if (g_submit_expectation == kPtcSubmitBufferedDelivery)
    {
        ptc_lstate_t *ls = lineGetState(line, t);
        twfRequire(ls->rx_delivery != NULL, "PTC did not publish its owned receive buffer before scheduling");
    }

    lineRef(line);
    lineUnref(line);
    ++g_schedule_calls;
    return kLineTaskSubmitRejectedSettled;
}

line_task_submit_result_e __wrap_lineScheduleTaskWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t,
                                                         sbuf_t *buf, LineTaskCancelFn on_cancel)
{
    ptc_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && g_submit_expectation == kPtcSubmitBufferedDelivery,
               "PacketsToConnection submitted an unexpected buffered task");
    twfRequire(line == fixture->line && t == fixture->ptc && task == ptcDeliverPayloadTask,
               "PacketsToConnection submitted the wrong buffered task");
    twfRequire(on_cancel == NULL, "PacketsToConnection requested lock-reentrant cancellation notification");
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "PacketsToConnection buffered submission did not hold the owner engine");
    twfRequire(lineIsOnCurrentWorker(line),
               "PacketsToConnection buffered delivery did not originate from the line owner");

    lineRef(line);
    lineReuseBuffer(line, buf);
    lineUnref(line);
    ++g_schedule_calls;
    ++g_buffer_settlements;
    return kLineTaskSubmitRejectedSettled;
}

static void ptcFixtureSetup(ptc_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetupWithBufferSizes(&fixture->env,
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     0,
                                     g_pool_size,
                                     g_pool_size);

    fixture->engine = wwLwipEngineCreate(0, fixture->env.loop);
    twfRequire(fixture->engine != NULL, "failed to create owner engine");

    fixture->ptc  = tunnelCreate(NULL, sizeof(ptc_tstate_t), sizeof(ptc_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->ptc != NULL, "failed to create the PacketsToConnection fixture tunnel");
    fixture->ptc->fnPayloadD         = ptcTunnelDownstreamPayload;
    fixture->ptc->onRetryUpstream    = ptcRetryRead;
    fixture->ptc->onProtocolProgress = ptcProtocolProgress;
    fixture->ptc->onLineCleanup = ptcCleanupLine;
    fixture->ptc->fnFinishD          = ptcTunnelDownstreamFinish;
    tunnel_t *sink                   = tunnelCreate(NULL, 0, 0);
    twfRequire(sink != NULL, "failed to create the packet sink");
    tunnelBind(sink, fixture->ptc);
    tunnelBind(fixture->ptc, fixture->next);
    tunnel_t *path[]     = {sink, fixture->ptc, fixture->next};
    fixture->chain       = twfChainCreate(path, 3, true);
    fixture->packet_line = tunnelchainGetWorkerPacketLine(fixture->chain, 0);
    twfRequire(fixture->packet_line != NULL && lineIsAlive(fixture->packet_line),
               "PacketsToConnection fixture has no live packet line");

    ptc_tstate_t *state              = tunnelGetState(fixture->ptc);
    state->mtu                       = 1500;
    state->owned_worker_count        = 1;
    state->owned_lines               = memoryAllocateZero(sizeof(*state->owned_lines));
    state->max_pending_bytes         = kPtcDefaultMaxPendingBytes;
    state->max_pending_entries       = kPtcMaxPendingEntries;
    state->pending_delivery_headroom = wwLwipBridgePendingDeliveryHeadroom(kRamProfileS1Memory);
    twfRequire(state->owned_lines != NULL, "failed to allocate the PTC owner registry");
    atomic_init(&state->stopping, false);
    quiescenceGateInit(&state->output_gate);
    quiescenceGateInit(&state->next_gate);
    twfRequire(quiescenceGateOpen(&state->output_gate), "failed to open the PTC output gate");
    twfRequire(quiescenceGateOpen(&state->next_gate), "failed to open the PTC next-callback gate");

    fixture->line = lineCreateForTunnel(fixture->ptc, 0);

    g_fixture            = fixture;
    g_submit_expectation = kPtcSubmitNone;
    g_schedule_calls     = 0;
    g_buffer_settlements = 0;
}

static void ptcFixtureRequirePacketLineAlive(const ptc_fixture_t *fixture)
{
    twfRequire(fixture->packet_line != NULL && lineIsAlive(fixture->packet_line),
               "PacketsToConnection destroyed the chain-owned packet line");
}

static void ptcFixtureTeardown(ptc_fixture_t *fixture)
{
    twfRequire(fixture->line == NULL, "PacketsToConnection fixture retained an owned normal line at teardown");
    ptcFixtureRequirePacketLineAlive(fixture);
    twfRequireNoLeakedBuffers();

    ptc_tstate_t *state = tunnelGetState(fixture->ptc);
    twfRequire(state->owned_lines[0] == NULL, "PacketsToConnection owner registry was not drained");
    memoryFree(state->owned_lines);
    state->owned_lines = NULL;

    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->ptc->prev);
    tunnelDestroy(fixture->next);
    tunnelDestroy(fixture->ptc);
    g_fixture = NULL;
    wwLwipEngineDestroy(fixture->engine);
    twfWorkerEnvTeardown(&fixture->env);
}

static struct tcp_pcb *ptcAttachTestPcb(ptc_fixture_t *fixture, uint32_t pcb_baseline)
{
    enterEngine();
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    twfRequire(pcb != NULL, "lwIP could not allocate a PTC test PCB");
    twfRequireEqualU32(
        ptcTcpPcbUsedLocked(), pcb_baseline + 1U, "PTC test PCB allocation did not raise the used-count once");
    ptc_lstate_t *ls = lineGetState(fixture->line, fixture->ptc);
    ptcLinestateInitialize(ls, fixture->ptc, fixture->line, kPtcLineKindTcp, pcb);
    tcp_arg(pcb, ls);
    tcp_recv(pcb, lwipThreadPtcTcpRecvCallback);
    tcp_sent(pcb, ptcTcpSendCompleteCallback);
    tcp_poll(pcb, ptcTcpPollCallback, kPtcWritePollInterval);
    tcp_err(pcb, lwipThreadPtcTcpConnectionErrorCallback);
    leaveEngine();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    runBridgeTask(fixture->ptc, fixture->line, ptcOpenLineTask);
    twfRequire(tunnelCanSend(fixture->ptc, fixture->line, true), "the service rejected Init");
    fixture->trace = (twf_trace_t) {0};
    return pcb;
}

static void caseOwnerRetryRefusalPublishesAndDrainsOwnedLine(void)
{
    twfSetCase("PacketsToConnection owner retry refusal inside its engine");
    tosResetProcessApi(true);

    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    const uint32_t  pcb_baseline = ptcTcpPcbUsed();
    struct tcp_pcb *pcb          = ptcAttachTestPcb(&fixture, pcb_baseline);
    ptc_lstate_t   *ls           = lineGetState(fixture.line, fixture.ptc);
    ls->write_poll_armed         = true;

    g_submit_expectation = kPtcSubmitControl;
    enterEngine();
    const err_t result = ptcTcpPollCallback(ls, pcb);
    twfRequireEqualU32(ptcTcpPcbUsedLocked(), pcb_baseline, "PTC retry refusal leaked its detached TCP PCB");
    leaveEngine();
    g_submit_expectation = kPtcSubmitNone;

    ptc_tstate_t *state = tunnelGetState(fixture.ptc);
    twfRequire(result == ERR_ABRT, "PTC retry refusal did not report the aborted PCB");
    twfRequireEqualU32(g_schedule_calls, 1, "PTC retry refusal submitted the wrong number of tasks");
    twfRequire(! ls->write_retry_queued && ! ls->write_poll_armed,
               "PTC retry refusal left its producer latch or poll armed");
    twfRequire(ls->tcp_pcb == NULL && ls->terminal_required,
               "PTC retry refusal did not detach and publish the terminal owner line");
    twfRequire(state->owned_lines[0] == fixture.line, "PTC owner registry lost the refused line");
    twfRequire(lineIsAlive(fixture.line), "PTC destroyed its owned line inside the protocol callback");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "PTC retained more than its creator reference");
    tosRequireAcceptedRequest(1);
    ptcFixtureRequirePacketLineAlive(&fixture);

    line_t *line = fixture.line;
    lineRef(line);
    ptcDrainTerminalLinesOnCurrentWorker(fixture.ptc, 0);
    twfRequire(state->owned_lines[0] == NULL, "PTC terminal owner drain left the line registered");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "PTC terminal owner drain reported a successful Finish");
    twfRequire(! lineIsAlive(line), "PTC terminal owner drain left its normal line alive");
    twfRequireLineStateZeroed(line, fixture.ptc, "PTC terminal owner drain left line state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "PTC terminal owner drain leaked a line reference");
    lineUnref(line);
    fixture.line = NULL;

    ptcFixtureTeardown(&fixture);
}

static void refusalWithoutOrderlyHandoff(void *argument)
{
    ptc_fixture_t *fixture = argument;
    ptc_lstate_t  *ls      = lineGetState(fixture->line, fixture->ptc);
    g_submit_expectation   = kPtcSubmitControl;
    enterEngine();
    discard ptcTcpPollCallback(ls, ls->tcp_pcb);
    leaveEngine();
}

static void caseRefusalWithoutOrderlyHandoffAborts(void)
{
    twfSetCase("PTC terminal refusal aborts when orderly handoff is unavailable");
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    discard ptcAttachTestPcb(&fixture, ptcTcpPcbUsed());
    ((ptc_lstate_t *) lineGetState(fixture.line, fixture.ptc))->write_poll_armed = true;
    tosResetProcessApi(false);
    tosRequireChildExit("PTC refused orderly handoff", refusalWithoutOrderlyHandoff, &fixture, kTosChildFallbackAbort);
    tosResetProcessApi(true);
    ptcCloseLineForStop(fixture.ptc, fixture.line);
    fixture.line = NULL;
    ptcFixtureTeardown(&fixture);
}

typedef struct corrupt_ack_s
{
    ptc_fixture_t *fixture;
    unsigned       mode;
} corrupt_ack_t;

static void corruptAckAccounting(void *argument)
{
    const corrupt_ack_t *test = argument;
    ptc_lstate_t        *ls   = lineGetState(test->fixture->line, test->fixture->ptc);
    enterEngine();
    ptcAckQueuePushBack(ls, 19);
    sbuf_ack_t *ack = sbuf_ack_queue_t_front_mut(&ls->ack_queue);
    if (test->mode == 3)
    {
        ls->pending_bytes = 18;
        ptcAckQueuePopFront(ls);
    }
    else
    {
        if (test->mode == 0)
            ack->written = 20;
        else if (test->mode == 1)
            ack->written = 19;
        else
            ack->submitted = 18;
        discard ptcTcpSendCompleteCallback(ls, ls->tcp_pcb, 19);
    }
    leaveEngine();
}

static void caseCorruptAckAccountingAborts(void)
{
    twfSetCase("PTC corrupted ACK ownership/accounting aborts in Release and Debug");
    tosResetProcessApi(true);
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    discard ptcAttachTestPcb(&fixture, ptcTcpPcbUsed());
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        corrupt_ack_t test = {.fixture = &fixture, .mode = mode};
        tosRequireChildExit("PTC corrupted ACK accounting", corruptAckAccounting, &test, kTosChildDirectAbort);
    }
    ptcCloseLineForStop(fixture.ptc, fixture.line);
    fixture.line = NULL;
    ptcFixtureTeardown(&fixture);
}

static void caseRefusedFinClearsRoute(void)
{
    twfSetCase("PTC refused FIN clears its route before terminal reconciliation");
    tosResetProcessApi(true);
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    const uint32_t            baseline = ptcTcpPcbUsed();
    struct tcp_pcb           *pcb      = ptcAttachTestPcb(&fixture, baseline);
    ptc_lstate_t             *ls       = lineGetState(fixture.line, fixture.ptc);
    interface_route_context_t route    = {.engine = fixture.engine};
    ls->route_ctx                      = &route;
    g_submit_expectation               = kPtcSubmitPeerFinish;
    enterEngine();
    twfRequire(lwipThreadPtcTcpRecvCallback(ls, pcb, NULL, ERR_OK) == ERR_ABRT,
               "a refused final callback must abort the PCB");
    leaveEngine();
    g_submit_expectation = kPtcSubmitNone;
    twfRequire(ls->tcp_pcb == NULL && ls->route_ctx == NULL && ls->terminal_required,
               "PTC error retained a stack attachment");
    twfRequireEqualU32(ptcTcpPcbUsed(), baseline, "PTC error leaked its PCB");
    tosRequireAcceptedRequest(1);
    lineRef(fixture.line);
    ptcDrainTerminalLinesOnCurrentWorker(fixture.ptc, 0);
    twfRequire(! lineIsAlive(fixture.line), "PTC error left its owned line alive");
    twfRequireLineStateZeroed(fixture.line, fixture.ptc, "PTC error left line state alive");
    lineUnref(fixture.line);
    fixture.line = NULL;
    ptcFixtureTeardown(&fixture);
}

static void caseCreditedDeliveryRefusalRollsBackCreditAndRetainsPbuf(void)
{
    twfSetCase("PacketsToConnection credited TCP delivery refusal");
    tosResetProcessApi(true);

    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    const uint32_t  pcb_baseline = ptcTcpPcbUsed();
    struct tcp_pcb *pcb          = ptcAttachTestPcb(&fixture, pcb_baseline);
    ptc_lstate_t   *ls           = lineGetState(fixture.line, fixture.ptc);

    enterEngine();
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 41, PBUF_RAM);
    twfRequire(p != NULL, "lwIP could not allocate the PTC test pbuf");
    memorySet(p->payload, 0xA6, p->len);
    const u16_t initial_ref = p->ref;

    g_submit_expectation = kPtcSubmitBufferedDelivery;
    const err_t result   = lwipThreadPtcTcpRecvCallback(ls, pcb, p, ERR_OK);
    g_submit_expectation = kPtcSubmitNone;
    twfRequireEqualU32(ptcTcpPcbUsedLocked(),
                       pcb_baseline + 1U,
                       "PTC rejected delivery released the PCB before explicit owner cleanup");
    leaveEngine();

    twfRequire(result == ERR_MEM, "PTC buffered refusal did not ask lwIP to replay its pbuf");
    twfRequireEqualU32(g_schedule_calls, 1, "PTC buffered refusal submitted the wrong number of tasks");
    twfRequireEqualU32(g_buffer_settlements, 0, "PTC transferred its owned accumulator to the scheduler");
    twfRequire(ls->rx_delivery == NULL, "PTC did not settle its receive accumulator on submission refusal");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(ls->rx_uncredited, 0, "PTC did not roll staged receive credit back exactly once");
    twfRequireEqualU32((uint32_t) p->ref, (uint32_t) initial_ref, "PTC consumed lwIP's replay pbuf on rejection");
    twfRequire(((const uint8_t *) p->payload)[0] == UINT8_C(0xA6), "PTC corrupted the retained replay pbuf");
    tosRequireNoProcessApiCall();
    ptcFixtureRequirePacketLineAlive(&fixture);

    enterEngine();
    twfRequireEqualU32((uint32_t) pbuf_free(p), 1, "PTC test pbuf did not release exactly once");
    leaveEngine();

    line_t *line = fixture.line;
    lineRef(line);
    ptcCloseLineForStop(fixture.ptc, line);
    twfRequireEqualU32(ptcTcpPcbUsed(), pcb_baseline, "PTC buffered-case owner cleanup leaked its TCP PCB");
    twfRequire(! lineIsAlive(line), "PTC buffered-case cleanup left its owned line alive");
    twfRequireLineStateZeroed(line, fixture.ptc, "PTC buffered-case cleanup left line state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "PTC buffered-case cleanup leaked a line reference");
    lineUnref(line);
    fixture.line = NULL;

    ptcFixtureTeardown(&fixture);
}

static void casePendingBudgetAllowsOneReadOfHeadroom(uint32_t pool_size, enum ram_profiles_e profile, uint32_t headroom)
{
    twfSetCase("PTC admits the RAM profile's delivery headroom across pool sizes and rejects excess bytes");
    g_pool_size = pool_size;
    for (unsigned excess = 0; excess <= 1; ++excess)
    {
        ptc_fixture_t fixture;
        ptcFixtureSetup(&fixture);
        const uint32_t baseline = ptcTcpPcbUsed();
        discard        ptcAttachTestPcb(&fixture, ptcTcpPcbUsed());
        ptc_tstate_t  *ts             = tunnelGetState(fixture.ptc);
        ptc_lstate_t  *ls             = lineGetState(fixture.line, fixture.ptc);
        ts->max_pending_bytes         = 256 * 1024;
        enterEngine();
        ls->tcp_pcb->snd_buf = 0;
        leaveEngine();
        ts->pending_delivery_headroom = wwLwipBridgePendingDeliveryHeadroom(profile);
        const uint32_t limit          = ts->max_pending_bytes + headroom;
        // Isolate this profile's protocol limit, including the 16 MiB
        // delivery allowance, from the smaller default WW line budget.
        buffer_budget_t budget;
        bufferbudgetInit(&budget, (buffer_budget_cost_t) {limit + 1U, 2U * (size_t) limit + pool_size});
        twfRequire(lineTryRebindBudget(fixture.ptc, fixture.line, false, &budget, SIZE_MAX),
                   "could not bind the delivery headroom budget");
        sbuf_t *buf = bufferpoolGetBestFit(fixture.env.pool, limit + excess, 0);
        sbufSetLength(buf, limit + excess);
        lineRef(fixture.line);
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, buf);
        if (excess == 0)
        {
            twfRequire(lineIsAlive(fixture.line) && ls->pending_bytes == limit &&
                           tunnelInputHeld(fixture.ptc, fixture.line, false),
                       "PTC missed the exact limit or failed to Block");
            buf = bufferpoolGetSmallBuffer(fixture.env.pool);
            sbufSetLength(buf, 1);
            tunnelPrevDownstreamPayload(fixture.next, fixture.line, buf);
            twfRequire(ls->pending_bytes == limit && lineQueuedPayloadCount(fixture.line, false) == 1,
                       "PTC admitted another write past a closed gate");
            tunnelFailLine(fixture.ptc, fixture.line);
        }
        twfRequire(! lineIsAlive(fixture.line) && ! fixture.trace.next_finish,
                   "PTC lost a required write but reported an ordinary Finish");
        twfReleaseObservedLine(fixture.line);
        fixture.line = NULL;
        bufferbudgetAssertEmpty(&budget);
        twfRequireEqualU32(ptcTcpPcbUsed(), baseline, "PTC overflow leaked its PCB");
        ptcFixtureTeardown(&fixture);
    }
    g_pool_size = 4096;
}

static void pauseOpenedService(tunnel_t *t, line_t *line)
{
    twfNextInit(t, line);
    tunnelHoldPressure(t, line, true);
    tunnelReleaseUpstreamInput(t, line);
}

static void runUdpOpenAndPayload(wevent_t *event)
{
    ptc_fixture_t *f = weventGetUserdata(event);
    runBridgeTask(f->ptc, f->line, ptcOpenLineTask);
    runBridgeDelivery(f->ptc, f->line, ptcDeliverPayloadTask, bufferpoolGetSmallBuffer(f->env.pool));
    twfRequire(f->trace.next_init == 1, "PTC missed Init");
}

static void receiveWhileBusy(void *context)
{
    ptc_fixture_t *f = context;
    tunnelNextUpstreamPayload(f->ptc, f->line, bufferpoolGetSmallBuffer(f->env.pool));
}

static void caseUdpInitFeedback(void)
{
    twfSetCase("PTC samples UDP pressure at arrival and private delivery");
    ptc_fixture_t f;
    ptcFixtureSetup(&f);
    f.next->fnInitU                                               = pauseOpenedService;
    ((ptc_tstate_t *) tunnelGetState(f.ptc))->udp_idle_timeout_ms = 60000;
    ptc_lstate_t *ls                                              = lineGetState(f.line, f.ptc);
    enterEngine();
    ptcLinestateInitialize(ls, f.ptc, f.line, kPtcLineKindUdp, NULL);
    leaveEngine();
    lineRef(f.line);
    wevent_t event = {.cb = runUdpOpenAndPayload, .userdata = &f};
    twfRequire(wloopPostEvent(f.env.loop, &event) && wloopProcessEvents(f.env.loop, 0) >= 0, "UDP service wake failed");
    twfRequire(! tunnelConsumerPaused(f.ptc, f.line, true) && tunnelWakePending(&ls->udp_idle_timer) &&
                   f.trace.next_payload == 1,
               "PTC latched transient Init pressure");
    tunnelHoldPressure(f.next, f.line, true);
    runBridgeDelivery(f.ptc, f.line, ptcDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(f.trace.next_payload == 1, "PTC admitted a datagram under pressure");
    tunnelReleaseUpstreamInput(f.next, f.line);
    wloopEnterOperation();
    twfSubmitWhileBusy(NULL, f.next, f.line, true, receiveWhileBusy, &f);
    runBridgeDelivery(f.ptc, f.line, ptcDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(lineQueuedPayloadCount(f.line, true) == 1 && ls->udp_ingress, "PTC lost its private suffix");
    tunnelHoldPressure(f.next, f.line, true);
    runBridgeDelivery(f.ptc, f.line, ptcDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(! ls->udp_ingress, "PTC retained a private suffix after observing pressure");
    wloopLeaveOperation(f.env.loop);
    tunnelReleaseUpstreamInput(f.next, f.line);
    twfRequire(f.trace.next_payload == 2, "PTC dropped the admitted datagram or replayed input held during Pause");
    ptcCloseLineForStop(f.ptc, f.line);
    twfReleaseObservedLine(f.line);
    f.line = NULL;
    ptcFixtureTeardown(&f);
}

static void establishOpenedService(tunnel_t *t, line_t *line)
{
    twfNextInit(t, line);
    // A later hop can replace shared line metadata while preparing its next hop.
    twfRequire(addresscontextSetIpAddress(lineGetSourceAddressContext(line), "10.38.0.2"), "source rewrite failed");
    tunnelPrevDownstreamEst(t, line);
}

static uint64_t serviceEpoch(void *context, const ip_addr_t *source)
{
    const ptc_fixture_t *f = context;
    ip_addr_t            peer;
    twfRequire(ipaddr_aton("10.37.0.1", &peer) && ipAddrCmp(source, &peer),
               "authorization used a later hop's source instead of the original flow");
    // Two accepted writes retire the original private source scope.
    return f->trace.next_payload < 2 ? 1 : 2;
}

static input_result_t receiveHeldDatagram(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t        *buf   = inputTake(input);
    const unsigned index = twfTrace(t)->next_payload;
    twfRequire(index < 2 && sbufGetLength(buf) == index && (index == 0 || sbufGetRawPtr(buf)[0] == 1),
               "PTC reordered UDP datagrams or dispatched a retired source");
    twfRecordNextPayload(t, line, buf);
    return kInputReady;
}

static void queueHeldDatagrams(wevent_t *event)
{
    ptc_fixture_t *f = weventGetUserdata(event);
    runBridgeTask(f->ptc, f->line, ptcOpenLineTask);
    for (unsigned i = 0; i < 3; ++i)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(f->env.pool);
        sbufSetLength(buf, i);
        memorySet(sbufGetMutablePtr(buf), (int) i, i);
        runBridgeDelivery(f->ptc, f->line, ptcDeliverPayloadTask, buf);
    }
    twfRequire(f->trace.next_payload == 0, "queued service replies did not hold UDP delivery");
}

static void caseUdpHeldEpoch(void)
{
    twfSetCase("PTC checks the original flow's source epoch on each held datagram");
    ptc_fixture_t f;
    ptcFixtureSetup(&f);
    ptc_tstate_t *state         = tunnelGetState(f.ptc);
    state->udp_idle_timeout_ms  = 60000;
    state->source_epoch         = serviceEpoch;
    state->source_epoch_context = &f;
    f.next->fnInitU             = establishOpenedService;
    f.next->fnPayloadU          = receiveHeldDatagram;
    f.ptc->fnEstD               = ptcTunnelDownstreamEst;
    ptc_lstate_t *ls            = lineGetState(f.line, f.ptc);
    enterEngine();
    ptcLinestateInitialize(ls, f.ptc, f.line, kPtcLineKindUdp, NULL);
    twfRequire(ipaddr_aton("10.37.0.1", &ls->peer_addr), "invalid UDP peer");
    addresscontextSetIpPortProtocol(lineGetSourceAddressContext(f.line), &ls->peer_addr, 9000, IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_UDP);
    ls->source_epoch = 1;
    leaveEngine();
    lineRef(f.line);
    wevent_t event = {.cb = queueHeldDatagrams, .userdata = &f};
    twfRequire(wloopPostEvent(f.env.loop, &event) && wloopProcessEvents(f.env.loop, 0) >= 0,
               "UDP delivery wake failed");
    twfRequire(f.trace.next_payload == 2 && ! f.trace.next_finish && ! lineIsAlive(f.line),
               "stale UDP epoch did not abort the service");
    twfReleaseObservedLine(f.line);
    f.line = NULL;
    ptcFixtureTeardown(&f);
}

static void caseResumeWaitsForDeliveryHeadroom(bool entry_limit)
{
    twfSetCase(entry_limit ? "PTC waits for an ACK record before another delivery"
                           : "PTC waits for ACK bytes before resuming another large delivery");
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    const uint32_t baseline = ptcTcpPcbUsed();
    discard        ptcAttachTestPcb(&fixture, baseline);
    ptc_tstate_t  *ts = tunnelGetState(fixture.ptc);
    ptc_lstate_t  *ls = lineGetState(fixture.line, fixture.ptc);
    enterEngine();
    if (entry_limit)
        ts->max_pending_entries = 1;
    ptcAckQueuePushBack(ls, entry_limit ? 1 : ts->max_pending_bytes + 1);
    sbuf_ack_t *ack  = sbuf_ack_queue_t_front_mut(&ls->ack_queue);
    ack->submitted   = ack->total;
    ls->write_paused = true;
    leaveEngine();
    tunnelHoldDownstreamInput(fixture.ptc, fixture.line);
    runBridgeTask(fixture.ptc, fixture.line, ptcWriteRetryTask);
    twfRequire(ls->write_paused, "PTC resumed while ACK records exhausted the budget");
    if (entry_limit)
        tunnelHoldPressure(fixture.next, fixture.line, true);
    runBridgeTask(fixture.ptc, fixture.line, ptcReleaseDownstreamInput);
    twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false) &&
                   tunnelInputHeld(fixture.ptc, fixture.line, false),
               "a stale PTC Resume bypassed renewed pressure");
    enterEngine();
    ack->written = ack->total;
    ptcAckQueuePopFront(ls);
    leaveEngine();
    runBridgeTask(fixture.ptc, fixture.line, ptcWriteRetryTask);
    twfRequire(! ls->write_paused, "PTC failed to resume after ACK records released the budget");
    if (entry_limit)
    {
        twfRequire(tunnelConsumerPaused(fixture.ptc, fixture.line, true), "PTC write Resume cleared receive pressure");
    }
    twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false) &&
                   ! tunnelInputHeld(fixture.ptc, fixture.line, false),
               "PTC did not publish Resume after headroom became available");
    lineRef(fixture.line);
    ptcCloseLineForStop(fixture.ptc, fixture.line);
    twfRequire(! lineIsAlive(fixture.line), "PTC cleanup left its owned line alive");
    lineUnref(fixture.line);
    fixture.line = NULL;
    twfRequireEqualU32(ptcTcpPcbUsed(), baseline, "PTC budget test leaked its PCB");
    ptcFixtureTeardown(&fixture);
}

static sbuf_t *sendBuffer(ptc_fixture_t *fixture, uint32_t offset, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->env.pool, length, 0);
    sbufSetLength(buf, length);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        bytes[i] = sendByte(offset + i);
    return buf;
}

static void observeWriteCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    ++write_cleanups;
    ptcCleanupLine(t, line, reason);
}

static void checkStoppedWrite(tunnel_t *bridge, line_t *line, uint32_t acknowledged)
{
    ptc_lstate_t *ls = lineGetState(line, bridge);
    twfRequire(sbuf_ack_queue_t_size(&ls->ack_queue) == 1 && tunnelInputHasItem(bridge, line, false),
               "PTC lost the partially acknowledged record");
    const sbuf_ack_t *ack = sbuf_ack_queue_t_front(&ls->ack_queue);
    twfRequire(ack->written == acknowledged && ack->total == kWriteSize && ls->pending_bytes == kWriteSize &&
                   ack->submitted == acknowledged && tunnelInputBytes(bridge, line, false) == kWriteSize - acknowledged,
               "PTC lost ACK accounting or changed the unwritten suffix");
}

static void runSegmentedWrite(bridge_close_mode_t mode, bridge_ack_time_t timing)
{
    ptc_fixture_t *fixture = g_fixture;
    ptc_tstate_t  *ts      = tunnelGetState(fixture->ptc);
    if (! fixture->line)
    {
        fixture->line = lineCreateForTunnel(fixture->ptc, 0);
    }
    struct tcp_pcb           *pcb   = ptcAttachTestPcb(fixture, 0);
    ptc_lstate_t             *ls    = lineGetState(fixture->line, fixture->ptc);
    interface_route_context_t route = {.engine = fixture->engine, .tunnel = fixture->ptc};
    write_peer_t              peer  = {0};
    enterEngine();
    ls->route_ctx = &route;
    attachWritePeer(&peer, &route.netif, pcb);
    leaveEngine();

    g_submit_expectation = kPtcSubmitLive;
    if (mode == kFullDrainInventory)
        twfRequire(ptcDrainBudgetReserve(ts, kPtcMaxDrainBytesTotal), "could not prefill the drain budget");
    for (unsigned i = 0; i < kWriteCount; ++i)
        tunnelPrevDownstreamPayload(fixture->next, fixture->line, sendBuffer(fixture, i * kWriteSize, kWriteSize));
    twfRequire(peer.received > 0 && peer.received < kWriteSize && ls->write_paused && ls->write_poll_armed,
               "PTC initial write did not make partial progress");
    const uint32_t before = fixture->trace.next_payload_bytes;
    if (mode == kPeerFinWithTail)
    {
        enterEngine();
        pcb->rcv_wnd -= 2;
        ls->rx_uncredited = 2;
        leaveEngine();
        stageReadBeforeFin(fixture->ptc, fixture->next, fixture->line, true, ptcDeliverPayloadTask);
        twfRequire(fixture->trace.next_payload_bytes == before + 1 && ls->rx_uncredited == 2 &&
                       ls->receive_credit.tail && sbufGetLength(ls->receive_credit.tail) == 1,
                   "PTC failed to retain the unsubmitted suffix");
    }
    drainSegmentedWrites(
        mode, timing, &peer, &route.netif, pcb, fixture->engine, fixture->line, fixture->ptc, fixture->next, false);
    if (mode == kPeerFinWithTail)
        twfRequire(fixture->trace.next_payload_bytes == before + 1 + (timing == kAckBeforeDeadline),
                   "PTC lost or duplicated the receive suffix at peer FIN");
    fixture->line = NULL;
    twfRequire(fixture->trace.next_finish ==
                   ((mode == kPeerFin || mode == kPeerFinWithTail) && timing == kAckBeforeDeadline),
               "PTC reflected Finish or announced success after output loss");
    if (mode == kFullDrainInventory)
        ptcDrainBudgetRelease(ts, kPtcMaxDrainBytesTotal);
    twfRequireNoLeakedBuffers();
    enterEngine();
    ptcTcpDrainDestroyRoute(&route);
    netif_remove(&route.netif);
    leaveEngine();
    twfRequire(ts->drain_count == 0 && ts->drain_bytes == 0 && ptcTcpPcbUsed() == 0, "PTC leaked drain resources");
}

static void caseSegmentPressure(bridge_close_mode_t mode)
{
    twfSetCase("PTC copies a prefix under segment pressure and drains the ordered suffix after Finish");
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    ptc_tstate_t *ts = tunnelGetState(fixture.ptc);
    mutexInit(&ts->drain_lock);
    fixture.ptc->onLineCleanup = observeWriteCleanup;
    runWriteCases(mode);
    mutexDestroy(&ts->drain_lock);
    ptcFixtureTeardown(&fixture);
}

static void requireQueuedBytes(struct tcp_pcb *pcb, uint32_t expected)
{
    uint32_t offset = 0;
    for (struct tcp_seg *seg = pcb->unsent; seg != NULL; seg = seg->next)
    {
        uint8_t bytes[TCP_MSS];
        twfRequire(seg->len <= sizeof(bytes), "PTC queued an oversized TCP segment");
        twfRequire(pbuf_copy_partial(seg->p, bytes, seg->len, seg->p->tot_len - seg->len) == seg->len,
                   "could not inspect the queued TCP payload");
        for (uint32_t i = 0; i < seg->len; ++i)
            twfRequire(bytes[i] == sendByte(offset + i), "PTC changed, duplicated or reordered TCP bytes");
        offset += seg->len;
    }
    twfRequireEqualU32(offset, expected, "PTC admitted the wrong number of bytes into lwIP");
}

static void caseScaledSendCapacity(unsigned mode)
{
    twfSetCase("PTC fills scaled TCP capacity across 16-bit writes and preserves a refused suffix in FIFO order");
    /* The default bridge budget must admit the entire 2 MiB stack capacity
     * before any ACK; otherwise a larger TCP_SND_BUF still pauses at 256 KiB. */
    const uint32_t length = mode == 0 ? 2U * 1024U * 1024U : 128U * 1024U;
    ptc_fixture_t  fixture;
    ptcFixtureSetup(&fixture);
    const uint32_t  baseline = ptcTcpPcbUsed();
    struct tcp_pcb *pcb      = ptcAttachTestPcb(&fixture, baseline);
    ptc_lstate_t   *ls       = lineGetState(fixture.line, fixture.ptc);
    enterEngine();
    pcb->state       = ESTABLISHED;
    pcb->mss         = TCP_MSS;
    pcb->snd_wnd_max = TCP_WND;
    /* No route: tcp_output leaves the real segmented bytes queued for inspection. */
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 1);
    TCP_REG_ACTIVE(pcb);
    tcp_nagle_disable(pcb);
    if (mode == 1)
        pcb->snd_buf = 0;
    if (mode == 2)
        pcb->snd_buf = 96U * 1024U;
    leaveEngine();
    tcp_write_calls     = 0;
    tcp_write_fail_from = mode == 3 ? 2 : 0;
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, sendBuffer(&fixture, 0, length));
    tcp_write_fail_from = 0;
    if (mode == 3)
        twfRequire(tcp_write_calls <= 1 + 16, "PTC exceeded the prefix retry bound");

    const uint32_t admitted = mode == 0 ? length : mode == 2 ? 96U * 1024U : mode == 3 ? UINT16_MAX : 0;
    enterEngine();
    requireQueuedBytes(pcb, admitted);
    leaveEngine();
    twfRequireEqualU32(ls->pending_bytes, length, "partial admission changed the ACK record total");
    twfRequireEqualU32((uint32_t) sbuf_ack_queue_t_size(&ls->ack_queue), 1, "PTC split one payload's ACK record");
    if (mode == 0)
    {
        twfRequire(! ls->write_paused && ! ls->write_poll_armed &&
                       ! tunnelConsumerPaused(fixture.next, fixture.line, false),
                   "PTC paused despite available scaled TCP capacity");
        twfRequire(sbuf_ack_queue_t_front(&ls->ack_queue)->submitted == length &&
                       ! tunnelInputHasItem(fixture.ptc, fixture.line, false),
                   "fully copied payload retained its sbuf");
    }
    else
    {
        twfRequire(ls->write_paused && sbuf_ack_queue_t_front(&ls->ack_queue)->submitted == admitted &&
                       tunnelInputBytes(fixture.ptc, fixture.line, false) == length - admitted,
                   "PTC retained already copied bytes or lost its suffix");
        /* A delivery already in flight must remain behind the older suffix. */
        const uint32_t later = 3333;
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, sendBuffer(&fixture, length, later));
        twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "queued suffix published a second Pause");
        enterEngine();
        if (mode == 1 || mode == 2)
            pcb->snd_buf += length + later;
        leaveEngine();
        twfRequire(ls->pending_bytes == length && lineQueuedPayloadCount(fixture.line, false) == 1 &&
                       lineInputCost(fixture.line, false).bytes == length - admitted + later,
                   "PTC counted a gated write as accepted TCP output");
        runBridgeTask(fixture.ptc, fixture.line, ptcWriteRetryTask);
        enterEngine();
        requireQueuedBytes(pcb, length + later);
        leaveEngine();
        twfRequire(! ls->write_paused && ! ls->write_poll_armed &&
                       ! tunnelInputHasItem(fixture.ptc, fixture.line, false),
                   "PTC retained pause state after admitting the complete FIFO");
        twfRequireEqualU32(ls->pending_bytes, length + later, "draining changed pending acknowledgement totals");
        // A poll retry and an ACK can both observe that the queue has drained.
        runBridgeTask(fixture.ptc, fixture.line, ptcReleaseDownstreamInput);
        runBridgeTask(fixture.ptc, fixture.line, ptcReleaseDownstreamInput);
        twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false),
                   "PTC released one write hold more than once");
    }
    twfRequireNoLeakedBuffers();
    lineRef(fixture.line);
    ptcCloseLineForStop(fixture.ptc, fixture.line);
    twfRequire(! lineIsAlive(fixture.line), "PTC send test cleanup left its owned line alive");
    lineUnref(fixture.line);
    fixture.line = NULL;
    twfRequireEqualU32(ptcTcpPcbUsed(), baseline, "PTC send test leaked its PCB");
    ptcFixtureTeardown(&fixture);
}

static bool                         output_probe, output_refuse, output_inline;
static unsigned                     output_messages, output_deliveries, output_allocations;
static sbuf_t                      *output_buffer;
static void                        *output_metadata;
static WorkerMessageCallback        output_callback;
static WorkerMessageCleanupCallback output_cleanup;
static uint8_t                      output_bytes[257];
static bool                         scope_probe;

void *__real_memoryAllocate(size_t size);
void *__wrap_memoryAllocate(size_t size);
void *__wrap_memoryAllocate(size_t size)
{
    if (output_probe)
        ++output_allocations;
    return __real_memoryAllocate(size);
}
worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *a, void *b, void *c);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *a, void *b, void *c);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback callback,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *a, void *b, void *c)
{
    if (scope_probe)
    {
        twfRequire(wid == 0 && ! output_callback && callback && cleanup && ! b && ! c,
                   "source retirement scheduled multiple callbacks in one turn");
        output_callback = callback;
        output_cleanup  = cleanup;
        output_metadata = a;
        ++output_messages;
        return kWorkerMessageSubmitAccepted;
    }
    if (! output_probe)
        return __real_sendWorkerMessageForceQueueWithCleanup(wid, callback, cleanup, a, b, c);
    twfRequire(wid == 0 && a == g_fixture->ptc, "wrong packet message route");
    output_metadata = c;
    twfRequire(g_twf_buffers.live_count == 1 && b == g_twf_buffers.live[0], "message did not own final sbuf");
    output_buffer   = b;
    output_callback = callback;
    output_cleanup  = cleanup;
    ++output_messages;
    if (output_refuse)
    {
        cleanup(a, b, c, kWorkerMessageCancelAdmissionClosed);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    return kWorkerMessageSubmitAccepted;
}

static void scopeAcknowledged(void *context, bool completed)
{
    unsigned *result = context;
    twfRequire(! *result, "source range acknowledged twice");
    *result = completed ? 1 : 2;
}

static void runScopeMessage(bool cancel)
{
    WorkerMessageCallback callback = output_callback;
    twfRequire(callback != NULL, "missing source retirement continuation");
    output_callback = NULL;
    if (cancel)
        output_cleanup(output_metadata, NULL, NULL, kWorkerMessageCancelAdmissionClosed);
    else
        callback(getCurrentWorker(), output_metadata, NULL, NULL);
}

static void caseScopeRetirement(bool cancel)
{
    twfSetCase("PTC revokes a source range in one owner pass before acknowledgement");
    ptc_fixture_t f;
    ptcFixtureSetup(&f);
    struct tcp_pcb *pcb = ptcAttachTestPcb(&f, 0);
    ip_addr_t       address, mask;
    twfRequire(ipaddr_aton("10.37.0.0", &address) && ipaddr_aton("255.255.255.0", &mask), "invalid test range");
    line_t *lines[4] = {f.line};
    lineRef(f.line);
    for (unsigned i = 0; i < ARRAY_SIZE(lines); ++i)
    {
        if (i)
        {
            lines[i] = twfObservedLine(f.ptc);
            enterEngine();
            ptcLinestateInitialize(lineGetState(lines[i], f.ptc), f.ptc, lines[i], kPtcLineKindUdp, NULL);
            leaveEngine();
        }
        twfRequire(
            addresscontextSetIpAddress(lineGetSourceAddressContext(lines[i]), i == 3 ? "10.38.0.1" : "10.37.0.1"),
            "invalid service source address");
        ptc_lstate_t *ls = lineGetState(lines[i], f.ptc);
        ls->peer_addr    = lineGetSourceAddressContext(lines[i])->ip_address;
        twfRequire(
            addresscontextSetIpAddress(lineGetSourceAddressContext(lines[i]), i == 3 ? "10.37.0.2" : "10.38.0.2"),
            "source rewrite failed");
    }
    // One flow already owes a FIN behind a blocked write. Two others
    // are still in the owner inventory when its source is withdrawn.
    enterEngine();
    pcb->snd_buf = 0;
    leaveEngine();
    tunnelPrevDownstreamPayload(f.next, f.line, sendBuffer(&f, 0, 1));
    tunnelPrevDownstreamPayload(f.next, f.line, sendBuffer(&f, 1, 1));
    runBridgeTask(f.ptc, f.line, ptcCloseLineTask);
    twfRequire(! lineCanStartWork(f.line, f.ptc) && lineIsAlive(f.line) && lineQueuedPayloadCount(f.line, false) == 1,
               "source retirement did not encounter a blocked close");
    scope_probe     = true;
    output_messages = 0;
    output_callback = NULL;
    unsigned result = 0;
    ptcRetireSourceRange(f.ptc, &address, &mask, 0, scopeAcknowledged, &result);
    wloopEnterOperation();
    tunnelFailLine(f.ptc, lines[1]);
    runScopeMessage(false);
    twfRequire(! result && output_messages == 2 && ! lineCanStartWork(lines[2], f.ptc),
               "source sweep failed to mark every match before owner cleanup");
    wloopLeaveOperation(f.env.loop);
    for (unsigned i = 0; i < 3; ++i)
        twfReleaseObservedLine(lines[i]);
    runScopeMessage(cancel);
    if (! cancel)
        runScopeMessage(false);
    twfRequire(output_messages == (cancel ? 2U : 3U) && result == (cancel ? 2U : 1U) &&
                   lineCanStartWork(lines[3], f.ptc) && lineIsAlive(f.packet_line),
               "source sweep acknowledged early, leaked a wake or disturbed another peer");
    scope_probe = false;
    ptcCloseLineForStop(f.ptc, lines[3]);
    twfReleaseObservedLine(lines[3]);
    f.line = NULL;
    ptcFixtureTeardown(&f);
}

static input_result_t outputSink(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buffer = inputTake(input);
    discard t;
    twfRequire(output_inline || wwLwipEngineCurrent() == NULL, "arbitrary neighbour entered active engine");
    twfRequire(line == g_fixture->packet_line && g_twf_buffers.live_count == 1 && buffer == g_twf_buffers.live[0],
               "delivery changed sbuf identity");
    if (! output_inline)
        twfRequire(buffer == output_buffer, "queue delivery copied output buffer");
    twfRequire(sbufGetLength(buffer) == sizeof(output_bytes) &&
                   memoryEqual(sbufGetRawPtr(buffer), output_bytes, sizeof(output_bytes)),
               "pbuf bytes changed");
    twfRequire(sbufGetHeadroom(buffer) >= 96, "packet output lost chain padding");
    ++output_deliveries;
    lineReuseBuffer(line, buffer);
    return kInputReady;
}

static void *cancelPacketOnForeignThread(void *argument)
{
    output_cleanup(argument, output_buffer, output_metadata, kWorkerMessageCancelTeardown);
    return NULL;
}

static void absorbControl(tunnel_t *t, line_t *packet_line)
{
    discard t;
    discard packet_line;
}

static void queuePacketFeedback(tunnel_t *t, line_t *packet_line)
{
    for (unsigned i = 0; i < 65; ++i)
        tunnelPacketPrevDownstreamPause(t, packet_line);
}

static uint64_t testEpoch(void *context, const ip_addr_t *source)
{
    twfRequire(ipAddrIsV4(source) && memoryEqual(&source->u_addr.ip4.addr, output_bytes + 16, 4),
               "scoped output looked up the wrong packet destination");
    return *(const uint64_t *) context;
}

static void casePacketOutput(bool certified, unsigned settlement, bool chained, bool scoped)
{
    twfSetCase("PTC final output sbuf and certified inline dispatch");
    ptc_fixture_t fixture;
    ptcFixtureSetup(&fixture);
    bufferpoolUpdateAllocationPaddings(
        fixture.env.pool, 96, 96, 96, bufferpoolGetSpliceBufferPadding(fixture.env.pool));
    /* Warm allocation before the measured output callback. */
    lineReuseBuffer(fixture.packet_line, bufferpoolGetBestFit(fixture.env.pool, 257, 96));
    twfBufferLedgerReset();
    node_t    sink_node = {.layer_group = kNodeLayer3,
                           .flags       = certified ? kNodeFlagPacketPayloadEnqueueOnly : kNodeFlagNone};
    tunnel_t *sink      = fixture.ptc->prev;
    sink->node          = &sink_node;
    sink->fnPayloadD    = outputSink;
    enterEngine();
    ptcLinestateInitialize(lineGetState(fixture.line, fixture.ptc), fixture.ptc, fixture.line, kPtcLineKindUdp, NULL);
    leaveEngine();
    if (certified)
    {
        twfRequire(! packettunnelCanEnqueueDownstreamInline(fixture.ptc, fixture.line), "normal line inlined");
        sink->next = NULL;
        twfRequire(! packettunnelCanEnqueueDownstreamInline(fixture.ptc, fixture.packet_line),
                   "one-sided edge inlined");
        sink->next            = fixture.ptc;
        sink_node.layer_group = kNodeLayer4;
        twfRequire(! packettunnelCanEnqueueDownstreamInline(fixture.ptc, fixture.packet_line), "stream edge inlined");
        sink_node.layer_group = kNodeLayer3;
        testWorkerUnbindWID();
        twfRequire(! packettunnelCanEnqueueDownstreamInline(fixture.ptc, fixture.packet_line),
                   "foreign worker inlined");
        testWorkerBindWID(0);
    }
    interface_route_context_t route = {.tunnel = fixture.ptc, .engine = fixture.engine, .packet_wid = 0};
    struct netif              netif = {.state = &route};
    for (unsigned i = 0; i < sizeof(output_bytes); ++i)
        output_bytes[i] = (uint8_t) i;
    ptc_tstate_t              *state    = tunnelGetState(fixture.ptc);
    uint64_t                   epoch    = 5;
    interface_route_context_t *routes[] = {&route};
    const bool                 delayed  = settlement >= 5;
    if (scoped)
    {
        state->source_epoch         = testEpoch;
        state->source_epoch_context = &epoch;
        state->routes_v4            = routes;
        state->route_worker_count   = 1;
        // The chained pbuf splits the destination across two spans. The
        // epoch lookup must use this datagram's complete destination.
        memoryZero(output_bytes, IP_HLEN);
        output_bytes[0] = 0x45;
        PUT_BE16(output_bytes + 2, sizeof(output_bytes));
        output_bytes[8] = 64;
        output_bytes[9] = IP_PROTO_UDP;
        PUT_BE32(output_bytes + 12, 0xc0000201U);
        PUT_BE32(output_bytes + 16, 0x0a250001U + settlement);
        PUT_BE16(output_bytes + 20, 53);
        PUT_BE16(output_bytes + 22, 9000);
        PUT_BE16(output_bytes + 24, sizeof(output_bytes) - IP_HLEN);
        twfRequire(calcFullPacketChecksum(output_bytes, sizeof(output_bytes)), "invalid scoped UDP output");
    }
    if (delayed)
    {
        sink->fnPacketPauseD = absorbControl;
        fixture.ptc->fnInitU = queuePacketFeedback;
        tunnelNextUpstreamInit(sink, fixture.packet_line);
        twfRequire(lineRunnableEventCount(fixture.packet_line) != 0, "missing backlog before scoped dispatch");
    }
    uint8_t     following_byte = 0xff;
    struct pbuf following      = {.payload = &following_byte, .len = 1, .tot_len = 1};
    struct pbuf tail           = {.payload = output_bytes + 17, .len = 240, .tot_len = 240, .next = &following};
    struct pbuf empty          = {.payload = NULL, .len = 0, .tot_len = 240, .next = &tail};

    struct pbuf head = {
        .payload = output_bytes,
        .len     = chained ? 17 : 257,
        .tot_len = 257,
        .next    = chained ? &empty : &following,
    };
    output_messages = output_deliveries = output_allocations = 0;
    output_inline                                            = certified;
    output_refuse                                            = settlement == 1;
    output_probe                                             = true;
    enterEngine();
    if (chained && ! certified && settlement == 0)
    {
        struct pbuf short_packet = head;
        ++short_packet.tot_len;
        twfRequire(ptcNetifOutput(&netif, &short_packet, NULL) == ERR_BUF,
                   "short pbuf packet consumed a byte from the following packet");
        twfRequire(output_messages == 0 && output_deliveries == 0, "short pbuf packet was published");
        twfRequire(g_twf_buffers.total_acquired == 1 && g_twf_buffers.total_recycled == 1,
                   "short pbuf packet did not recycle its destination exactly once");
        twfRequireNoLeakedBuffers();
        twfBufferLedgerReset();
        output_allocations = 0;
    }
    err_t result = ptcNetifOutput(&netif, &head, NULL);
    leaveEngine();
    output_probe = false;
    twfRequire(result == (output_refuse && ! certified ? ERR_MEM : ERR_OK), "packet output result");
    twfRequire((scoped || output_allocations == 0) && g_twf_buffers.total_acquired == 1,
               "output retained an intermediate packet allocation");
    twfRequire(output_messages == (certified ? 0 : 1), "wrong output message count");
    if (! certified && ! output_refuse)
    {
        twfRequire((output_metadata != NULL) == scoped, "only epoch-checked packets need a delivery record");
        if (settlement == 2 || settlement == 3)
        {
            if (settlement == 3)
            {
                pthread_t thread;
                twfRequire(pthread_create(&thread, NULL, cancelPacketOnForeignThread, fixture.ptc) == 0,
                           "foreign cancellation thread creation");
                twfRequire(pthread_join(thread, NULL) == 0, "foreign cancellation thread join");
            }
            else
                output_cleanup(fixture.ptc, output_buffer, output_metadata, kWorkerMessageCancelQuiesced);
        }
        else
        {
            if (settlement == 4)
                quiescenceGateClose(&((ptc_tstate_t *) tunnelGetState(fixture.ptc))->output_gate);
            output_callback(&fixture.env.worker, fixture.ptc, output_buffer, output_metadata);
            if (delayed)
            {
                twfRequire(output_deliveries == 0 && route.output_count == 1 && route.output_charge != 0,
                           "a tagged output entered the busy dispatcher unchecked");
                if (settlement == 6)
                    epoch++;
                if (settlement == 7)
                    quiescenceGateClose(&state->output_gate);
                for (unsigned i = 0; i < 4; ++i)
                    discard wloopProcessEvents(fixture.env.loop, 0);
                twfRequire(! wloopDeferPending(&route.output_wake) && route.output_count == 0 &&
                               route.output_charge == 0,
                           "tagged output did not settle on its owner worker");
            }
        }
    }
    twfRequire(output_deliveries == ((certified || settlement == 0 || settlement == 5) ? 1 : 0),
               "wrong delivery count");
    twfRequireNoLeakedBuffers();
    quiescenceGateClose(&state->output_gate);
    enterEngine();
    twfRequire(ptcNetifOutput(&netif, &head, NULL) == ERR_IF, "closed output gate accepted work");
    leaveEngine();
    twfRequire(g_twf_buffers.total_acquired == 1, "closed gate allocated a buffer");
    tunnelCloseFrom(fixture.ptc, fixture.line);
    fixture.line = NULL;
    ptcFixtureTeardown(&fixture);
}

int main(void)
{
    twfRequire(lwipTestRuntimeInitialize(), "failed to initialize the lwIP random runtime");
    wwLwipEngineSharedInit();
    ptcRxWrapperPoolInitializeOnce();

    for (unsigned chained = 0; chained < 2; ++chained)
    {
        casePacketOutput(true, 0, chained, false);
        for (unsigned settlement = 0; settlement < 8; ++settlement)
        {
            if (settlement < 5)
                casePacketOutput(false, settlement, chained, false);
            casePacketOutput(false, settlement, chained, true);
        }
    }

    const uint32_t headroom_pool_sizes[] = {4096, 65536, 131072};
    for (size_t i = 0; i < ARRAY_SIZE(headroom_pool_sizes); ++i)
        casePendingBudgetAllowsOneReadOfHeadroom(headroom_pool_sizes[i], kRamProfileS1Memory, 2U * 1024U * 1024U);
    casePendingBudgetAllowsOneReadOfHeadroom(4U * 1024U * 1024U, kRamProfileL2Memory, 16U * 1024U * 1024U);
    caseResumeWaitsForDeliveryHeadroom(false);
    caseResumeWaitsForDeliveryHeadroom(true);
    caseUdpInitFeedback();
    caseUdpHeldEpoch();
    caseScopeRetirement(false);
    caseScopeRetirement(true);
    for (unsigned mode = 0; mode < 4; ++mode)
        caseScaledSendCapacity(mode);
    caseOwnerRetryRefusalPublishesAndDrainsOwnedLine();
    caseRefusalWithoutOrderlyHandoffAborts();
    caseCorruptAckAccountingAborts();
    caseRefusedFinClearsRoute();
    caseCreditedDeliveryRefusalRollsBackCreditAndRetainsPbuf();

    wwLwipEngineSharedCleanup();
    startLimitedStack();
    for (bridge_close_mode_t mode = kApplicationFinish; mode <= kFullDrainInventory; ++mode)
        caseSegmentPressure(mode);
    wwLwipEngineSharedCleanup();
    lwipTestRuntimeCleanup();
    puts("packetstoconnection_schedule_rejection_test: all cases passed");
    return 0;
}
