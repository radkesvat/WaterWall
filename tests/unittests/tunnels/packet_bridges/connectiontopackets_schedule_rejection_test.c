/*
 * Covers: connectiontopackets schedule rejection; the explicit inputs, callbacks and expected results
 * below define this suite.
 * Cases: casePacketInit, caseOwnerRetryRefusalPublishesAndDrainsTerminalLine,
 * caseCreditedDeliveryRefusalTransfersBufferAndRetainsPbuf, casePendingBudgetAllowsOneReadOfHeadroom,
 * caseTerminalPayloadReentry, caseOwnerClosesDuringDelivery, caseCreditHeldAtHandoff, caseStopOrdering,
 * caseScaledSendCapacity, caseSegmentPressure, caseClosingRoute, caseUdpTasksAfterQuiesceRequest,
 * casePausedUdpReadAtDeadline
 * CTest: waterwall.connectiontopackets_schedule_rejection_unit
 */
/* Real CTP owner-engine callbacks reconcile refused scheduled work without
 * losing borrowed-line, pbuf or buffer ownership. */

#include "ConnectionToPackets/structure.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/lwip/lwip_test_runtime.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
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

typedef enum ctp_submit_expectation_e
{
    kCtpSubmitNone = 0,
    kCtpSubmitControl,
    kCtpSubmitLive,
    kCtpSubmitBufferedDelivery,
} ctp_submit_expectation_t;

typedef struct ctp_fixture_s
{
    twf_worker_env_t  env;
    twf_trace_t       trace;
    tunnel_t         *prev;
    tunnel_t         *prefix;
    tunnel_t         *ctp;
    tunnel_chain_t   *chain;
    line_t           *line;
    line_t           *packet_line;
    uint32_t          owner_finish_calls;
    uint32_t          received;
    ctp_line_kind_t   kind;
    ww_lwip_engine_t *engine;
} ctp_fixture_t;

static uint32_t                 g_pool_size = 4096;
static ctp_fixture_t           *g_fixture;
static ctp_submit_expectation_t g_submit_expectation;
static uint32_t                 g_schedule_calls;
static uint32_t                 g_buffer_settlements;
static ww_lwip_engine_t        *test_previous;
static unsigned                 tcp_output_calls;
err_t                           __real_tcp_output(struct tcp_pcb *);
err_t                           __wrap_tcp_output(struct tcp_pcb *);
err_t                           __wrap_tcp_output(struct tcp_pcb *pcb)
{
    ++tcp_output_calls;
    return __real_tcp_output(pcb);
}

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

static uint32_t ctpTcpPcbUsedLocked(void)
{
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "ConnectionToPackets read PCB statistics without the owner engine");
    twfRequire(lwip_stats.memp[MEMP_TCP_PCB] != NULL, "lwIP did not publish TCP PCB pool statistics");
    return (uint32_t) lwip_stats.memp[MEMP_TCP_PCB]->used;
}

static uint32_t ctpTcpPcbUsed(void)
{
    enterEngine();
    const uint32_t used = ctpTcpPcbUsedLocked();
    leaveEngine();
    return used;
}

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    if (g_submit_expectation == kCtpSubmitLive)
        return __real_lineScheduleTask(line, task, t, on_cancel);
    ctp_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && g_submit_expectation == kCtpSubmitControl,
               "ConnectionToPackets submitted an unexpected no-buffer task");
    twfRequire(line == fixture->line && t == fixture->ctp && task == ctpResumeWriteTask,
               "ConnectionToPackets submitted the wrong control task");
    twfRequire(on_cancel == NULL, "ConnectionToPackets requested lock-reentrant cancellation notification");
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "ConnectionToPackets control submission did not hold the owner engine");
    twfRequire(lineIsOnCurrentWorker(line),
               "ConnectionToPackets control refusal did not originate from its owner engine");

    lineRef(line);
    lineUnref(line);
    ++g_schedule_calls;
    return kLineTaskSubmitRejectedSettled;
}

line_task_submit_result_e __wrap_lineScheduleTaskWithBuf(line_t *const line, LineTaskFnWithBuf task, tunnel_t *t,
                                                         sbuf_t *buf, LineTaskCancelFn on_cancel)
{
    ctp_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && g_submit_expectation == kCtpSubmitBufferedDelivery,
               "ConnectionToPackets submitted an unexpected buffered task");
    twfRequire(line == fixture->line && t == fixture->ctp && task == ctpDeliverPayloadTask,
               "ConnectionToPackets submitted the wrong buffered task");
    twfRequire(on_cancel == NULL, "ConnectionToPackets requested lock-reentrant cancellation notification");
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine,
               "ConnectionToPackets buffered submission did not hold the owner engine");
    twfRequire(lineIsOnCurrentWorker(line),
               "ConnectionToPackets buffered delivery did not originate from the line owner");

    /* Synchronous owner-worker refusal: the real scheduler retains the line,
     * then recycles the unconditionally transferred buffer before returning. */
    lineRef(line);
    lineReuseBuffer(line, buf);
    lineUnref(line);
    ++g_schedule_calls;
    ++g_buffer_settlements;
    return kLineTaskSubmitRejectedSettled;
}

static void ctpOwnerFinish(tunnel_t *prev, line_t *line)
{
    ctp_fixture_t *fixture = g_fixture;
    twfRequire(fixture != NULL && prev == fixture->prev && line == fixture->line,
               "ConnectionToPackets finished an unexpected borrowed line");
    ++fixture->owner_finish_calls;
    ++fixture->trace.prev_finish;
    twfRecord(&fixture->trace, 'f');
}

static void initFixtureFlow(tunnel_t *t, line_t *line)
{
    ctp_lstate_t *ls = lineGetState(line, t);
    ctpLinestateInitialize(ls, t, line, g_fixture->kind);
    ls->engine = g_fixture->engine;
    if (g_fixture->prefix != NULL)
        ctpCloseLineTowardPrevWithoutDrain(t, line);
}

static void holdUploadBeforeDial(tunnel_t *t, line_t *line)
{
    tunnelHoldUpstreamInput(t, line);
}

/* The packet Init is queued before Start. Its worker checks admission at delivery. */
static void casePacketInit(bool refuse_second)
{
    twfSetCase(refuse_second ? "CTP refuses startup when the second worker rejects packet Init"
                             : "CTP rechecks admission on each worker");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, 4096, 1024);
    twf_trace_t trace = {0};
    tunnel_t   *ctp   = tunnelCreate(NULL, sizeof(ctp_tstate_t), sizeof(ctp_lstate_t));
    tunnel_t   *next  = twfCreateNextTunnel(&trace);
    twfRequire(ctp != NULL, "failed to create CTP startup fixture");
    tunnelBind(ctp, next);
    tunnel_chain_t *chain = twfChainCreateForWorkers((tunnel_t *[]) {ctp, next}, 2, true, env.count);
    ctp_tstate_t   *state = tunnelGetState(ctp);
    atomic_init(&state->accepting, false);
    if (refuse_second)
        workerMessagesCloseAdmission(&env.workers[1]);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    ctpTunnelOnPrepare(ctp);
    twfRequire(! ctpTunnelAccepting(ctp), "CTP opened admission before Start");
    if (! startupFailurePending())
        ctpTunnelOnStart(ctp);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(! trace.next_init, "CTP ran packet Init during startup");
    if (refuse_second)
    {
        twfRequire(! wwStartupSucceeded(result) && result.exit_code == 1 && ! ctpTunnelAccepting(ctp),
                   "CTP left admission open after partial packet Init refusal");
    }
    else
    {
        twfRequire(wwStartupSucceeded(result), "CTP failed to admit both packet Init posts");
        tosPumpWorker(&env, 0);
        twfRequire(trace.next_init == 1, "CTP missed or repeated the first worker's Init");
    }
    ctpTunnelOnQuiesceRequest(ctp);
    if (! refuse_second)
    {
        tosPumpWorker(&env, 1);
        twfRequire(trace.next_init == 1, "late CTP packet Init crossed closed admission");
    }
    // On rollback the first worker still owns an accepted Init.
    for (wid_t wid = 0; wid < env.count; ++wid)
    {
        const wid_t previous = tosSetCurrentWorker(wid);
        workerMessagesCloseAdmission(&env.workers[wid]);
        workerMessagesCleanupPending(&env.workers[wid]);
        discard tosSetCurrentWorker(previous);
    }
    tosRequireNoProcessApiCall();
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(ctp);
    tosWorkerEnvTeardown(&env);
}

static void ctpFixtureSetupWithKind(ctp_fixture_t *fixture, ctp_line_kind_t kind, bool delayed)
{
    memoryZero(fixture, sizeof(*fixture));
    fixture->kind = kind;
    twfWorkerEnvSetupWithBufferSizes(&fixture->env,
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     0,
                                     g_pool_size,
                                     g_pool_size);

    fixture->engine = wwLwipEngineCreate(0, fixture->env.loop);
    twfRequire(fixture->engine != NULL, "failed to create owner engine");

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->ctp  = tunnelCreate(NULL, sizeof(ctp_tstate_t), sizeof(ctp_lstate_t));
    twfRequire(fixture->ctp != NULL, "failed to create the ConnectionToPackets fixture tunnel");
    tunnel_t *path[3] = {fixture->prev};
    size_t    count   = 1;
    if (delayed)
    {
        fixture->prefix = tunnelCreate(NULL, 0, 0);
        twfRequire(fixture->prefix != NULL, "failed to create the resolving prefix");
        fixture->prefix->fnInitU = holdUploadBeforeDial;
        tunnelBind(fixture->prev, fixture->prefix);
        path[count++] = fixture->prefix;
    }
    tunnelBind(path[count - 1], fixture->ctp);
    path[count++]            = fixture->ctp;
    fixture->prev->fnFinishD = ctpOwnerFinish;

    fixture->ctp->fnInitU            = initFixtureFlow;
    fixture->ctp->onRetryDownstream  = ctpRetryRead;
    fixture->ctp->onProtocolProgress = ctpProtocolProgress;
    fixture->ctp->onLineCleanup = ctpCleanupLine;
    fixture->ctp->fnFinishU          = ctpTunnelUpstreamFinish;
    fixture->ctp->fnPayloadU         = ctpTunnelUpstreamPayload;
    fixture->chain              = twfChainCreate(path, count, true);
    fixture->packet_line             = tunnelchainGetWorkerPacketLine(fixture->chain, 0);
    twfRequire(fixture->packet_line != NULL && lineIsAlive(fixture->packet_line),
               "ConnectionToPackets fixture has no live packet line");

    ctp_tstate_t *state              = tunnelGetState(fixture->ctp);
    state->netifs_count              = 1;
    state->terminal_lines            = memoryAllocateZero(sizeof(*state->terminal_lines));
    state->active_lines              = memoryAllocateZero(sizeof(*state->active_lines));
    state->max_pending_bytes         = kCtpDefaultMaxPendingBytes;
    state->pending_delivery_headroom = wwLwipBridgePendingDeliveryHeadroom(kRamProfileS1Memory);
    twfRequire(state->active_lines != NULL, "failed to allocate active inventory");
    twfRequire(state->terminal_lines != NULL, "failed to allocate the CTP terminal registry");
    twfRequire(ctpFlowRegistryInitialize(state), "failed to initialize the CTP flow registry");
    atomic_init(&state->accepting, false);
    ctpTunnelOnStart(fixture->ctp);

    g_fixture     = fixture;
    fixture->line = lineCreateForTunnel(fixture->prev, 0);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line),
                                  kind == kCtpLineKindTcp ? IP_PROTO_TCP : IP_PROTO_UDP);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    g_submit_expectation = kCtpSubmitNone;
    g_schedule_calls     = 0;
    g_buffer_settlements = 0;
}

static void ctpFixtureSetup(ctp_fixture_t *fixture)
{
    ctpFixtureSetupWithKind(fixture, kCtpLineKindTcp, false);
}

static void ctpFixtureRequirePacketLineAlive(const ctp_fixture_t *fixture)
{
    twfRequire(fixture->packet_line != NULL && lineIsAlive(fixture->packet_line),
               "ConnectionToPackets destroyed the chain-owned packet line");
}

static void ctpFixtureTeardown(ctp_fixture_t *fixture)
{
    twfRequire(fixture->line == NULL, "ConnectionToPackets fixture retained a normal line at teardown");
    ctpFixtureRequirePacketLineAlive(fixture);
    twfRequireNoLeakedBuffers();

    ctp_tstate_t *state = tunnelGetState(fixture->ctp);
    ctpFlowRegistryDestroy(state);
    twfRequire(state->active_lines[0] == NULL, "borrowed line inventory not empty");
    memoryFree(state->active_lines);
    memoryFree(state->terminal_lines);
    state->terminal_lines = NULL;

    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->ctp);
    if (fixture->prefix != NULL)
        tunnelDestroy(fixture->prefix);
    tunnelDestroy(fixture->prev);
    g_fixture = NULL;
    wwLwipEngineDestroy(fixture->engine);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseDialRefusal(bool upload)
{
    twfSetCase(upload ? "a failed bridge dial cancels a resolver's parked upload"
                      : "an unused bridge dial reports ordinary refusal");
    ctp_fixture_t fixture;
    ctpFixtureSetupWithKind(&fixture, kCtpLineKindTcp, true);
    line_t *line = fixture.line;
    lineRef(line);
    if (upload)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufAppendBytesInPlace(buf, "x", 1);
        tunnelNextUpstreamPayload(fixture.prev, line, buf);
        twfRequire(tunnelReceiverPayloadPending(fixture.prefix, line, true) &&
                       ! lineTunnelIsAttached(line, fixture.ctp),
                   "the pending upload entered the uninitialized bridge");
    }
    tunnelNextUpstreamInit(fixture.prefix, line);
    twfRequire(! lineIsAlive(line) && line->aborting == upload && fixture.owner_finish_calls == ! upload,
               "dial refusal reported graceful completion of a lost upload");
    twfReleaseObservedLine(line);
    fixture.line = NULL;
    ctpFixtureTeardown(&fixture);
}

static struct tcp_pcb *ctpAttachTestPcb(ctp_fixture_t *fixture, uint32_t pcb_baseline)
{
    ctp_lstate_t *ls = lineGetState(fixture->line, fixture->ctp);

    enterEngine();
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    twfRequire(pcb != NULL, "lwIP could not allocate a CTP test PCB");
    twfRequireEqualU32(
        ctpTcpPcbUsedLocked(), pcb_baseline + 1U, "CTP test PCB allocation did not raise the used-count once");
    ls->tcp_pcb = pcb;
    tcp_arg(pcb, ls);
    tcp_recv(pcb, ctpTcpRecvCallback);
    tcp_sent(pcb, ctpTcpSentCallback);
    tcp_poll(pcb, ctpTcpPollCallback, kCtpWritePollInterval);
    tcp_err(pcb, ctpTcpErrorCallback);
    leaveEngine();
    return pcb;
}

static void ctpCloseFixtureLine(ctp_fixture_t *fixture)
{
    line_t *line = fixture->line;
    lineRef(line);
    ctpCloseLineTowardPrevWithoutDrain(fixture->ctp, line);
    twfRequire(! lineIsAlive(line), "CTP normal-line owner did not destroy the closed line");
    twfRequireLineStateZeroed(line, fixture->ctp, "CTP close left line state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "CTP close leaked a physical line reference");
    lineUnref(line);
    fixture->line = NULL;
}

static void caseOwnerRetryRefusalPublishesAndDrainsTerminalLine(void)
{
    twfSetCase("ConnectionToPackets owner retry refusal inside its engine");
    tosResetProcessApi(true);

    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  pcb_baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb          = ctpAttachTestPcb(&fixture, pcb_baseline);
    ctp_lstate_t   *ls           = lineGetState(fixture.line, fixture.ctp);
    ls->connected                = true;
    ls->write_blocked            = true;
    ls->write_poll_armed         = true;
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "CTP took an extra reference for its borrowed slot");

    g_submit_expectation = kCtpSubmitControl;
    enterEngine();
    const err_t result = ctpTcpPollCallback(ls, pcb);
    twfRequireEqualU32(ctpTcpPcbUsedLocked(), pcb_baseline, "CTP retry refusal leaked its detached TCP PCB");
    leaveEngine();
    g_submit_expectation = kCtpSubmitNone;

    ctp_tstate_t *state = tunnelGetState(fixture.ctp);
    twfRequire(result == ERR_ABRT, "CTP retry refusal did not report the aborted PCB");
    twfRequireEqualU32(g_schedule_calls, 1, "CTP retry refusal submitted the wrong number of tasks");
    twfRequire(! ls->write_retry_queued && ! ls->write_poll_armed,
               "CTP retry refusal left its producer latch or poll armed");
    twfRequire(ls->tcp_pcb == NULL && ls->terminal_pending,
               "CTP retry refusal did not detach and publish the terminal line");
    twfRequire(state->terminal_lines[0] == fixture.line, "CTP terminal registry did not own the refused line");
    twfRequire(lineIsAlive(fixture.line), "CTP destroyed a borrowed normal line from the lwIP callback");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 2, "expected the creator and CTP terminal registry references");
    tosRequireAcceptedRequest(1);
    ctpFixtureRequirePacketLineAlive(&fixture);

    line_t *line = fixture.line;
    lineRef(line);
    ctpDrainTerminalLinesOnCurrentWorker(fixture.ctp, 0);
    twfRequire(state->terminal_lines[0] == NULL, "CTP owner drain left the terminal registry populated");
    twfRequireEqualU32(fixture.owner_finish_calls, 0, "CTP owner drain reported a successful Finish after refusal");
    twfRequire(! lineIsAlive(line), "CTP owner drain left the borrowed line logically alive");
    twfRequireLineStateZeroed(line, fixture.ctp, "CTP owner drain left line state alive");
    twfRequireEqualU32(twfLineRefCount(line), 1, "CTP owner drain leaked a line reference");
    lineUnref(line);
    fixture.line = NULL;

    ctpFixtureTeardown(&fixture);
}

static void refusalWithoutOrderlyHandoff(void *argument)
{
    ctp_fixture_t *fixture = argument;
    ctp_lstate_t  *ls      = lineGetState(fixture->line, fixture->ctp);
    g_submit_expectation   = kCtpSubmitControl;
    enterEngine();
    discard ctpTcpPollCallback(ls, ls->tcp_pcb);
    leaveEngine();
}

static void caseRefusalWithoutOrderlyHandoffAborts(void)
{
    twfSetCase("CTP terminal refusal aborts when orderly handoff is unavailable");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    discard       ctpAttachTestPcb(&fixture, ctpTcpPcbUsed());
    ctp_lstate_t *ls     = lineGetState(fixture.line, fixture.ctp);
    ls->connected        = true;
    ls->write_blocked    = true;
    ls->write_poll_armed = true;
    tosResetProcessApi(false);
    tosRequireChildExit("CTP refused orderly handoff", refusalWithoutOrderlyHandoff, &fixture, kTosChildFallbackAbort);
    tosResetProcessApi(true);
    ctpCloseFixtureLine(&fixture);
    ctpFixtureTeardown(&fixture);
}

static void caseCreditedDeliveryRefusalTransfersBufferAndRetainsPbuf(void)
{
    twfSetCase("ConnectionToPackets credited TCP delivery refusal");
    tosResetProcessApi(true);

    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  pcb_baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb          = ctpAttachTestPcb(&fixture, pcb_baseline);
    ctp_lstate_t   *ls           = lineGetState(fixture.line, fixture.ctp);

    enterEngine();
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 37, PBUF_RAM);
    twfRequire(p != NULL, "lwIP could not allocate the CTP test pbuf");
    memorySet(p->payload, 0x5A, p->len);
    const u16_t initial_ref = p->ref;

    g_submit_expectation = kCtpSubmitBufferedDelivery;
    const err_t result   = ctpTcpRecvCallback(ls, pcb, p, ERR_OK);
    g_submit_expectation = kCtpSubmitNone;
    twfRequireEqualU32(ctpTcpPcbUsedLocked(),
                       pcb_baseline + 1U,
                       "CTP rejected delivery released the PCB before explicit flow cleanup");
    leaveEngine();

    twfRequire(result == ERR_MEM, "CTP buffered refusal did not ask lwIP to replay its pbuf");
    twfRequireEqualU32(g_schedule_calls, 1, "CTP buffered refusal submitted the wrong number of tasks");
    twfRequireEqualU32(g_buffer_settlements, 1, "CTP scheduler did not settle the transferred sbuf once");
    twfRequireEqualU32(ls->rx_uncredited, 0, "CTP advanced receive credit after rejected delivery");
    twfRequireEqualU32((uint32_t) p->ref, (uint32_t) initial_ref, "CTP consumed lwIP's replay pbuf on rejection");
    twfRequire(((const uint8_t *) p->payload)[0] == UINT8_C(0x5A), "CTP corrupted the retained replay pbuf");
    tosRequireNoProcessApiCall();
    ctpFixtureRequirePacketLineAlive(&fixture);

    enterEngine();
    twfRequireEqualU32((uint32_t) pbuf_free(p), 1, "CTP test pbuf did not release exactly once");
    discard ctpTcpAbortFlowLocked(fixture.ctp, ls);
    twfRequireEqualU32(ctpTcpPcbUsedLocked(), pcb_baseline, "CTP buffered-case cleanup leaked its TCP PCB");
    leaveEngine();

    ctpCloseFixtureLine(&fixture);
    twfRequireEqualU32(fixture.owner_finish_calls, 1, "CTP buffered-case owner did not receive one Finish");
    ctpFixtureTeardown(&fixture);
}

static void casePendingBudgetAllowsOneReadOfHeadroom(uint32_t pool_size, enum ram_profiles_e profile, uint32_t headroom)
{
    twfSetCase("CTP admits the RAM profile's delivery headroom across pool sizes and rejects excess bytes");
    g_pool_size = pool_size;
    for (unsigned excess = 0; excess <= 1; ++excess)
    {
        ctp_fixture_t fixture;
        ctpFixtureSetup(&fixture);
        const uint32_t baseline       = ctpTcpPcbUsed();
        ctp_tstate_t  *ts             = tunnelGetState(fixture.ctp);
        ts->pending_delivery_headroom = wwLwipBridgePendingDeliveryHeadroom(profile);
        const uint32_t limit          = ts->max_pending_bytes + headroom;
        // Isolate this profile's protocol limit, including the 16 MiB
        // delivery allowance, from the smaller default WW line budget.
        buffer_budget_t budget;
        bufferbudgetInit(&budget, (buffer_budget_cost_t) {limit + 1U, 2U * (size_t) limit + pool_size});
        twfRequire(lineTryRebindBudget(fixture.ctp, fixture.line, true, &budget, SIZE_MAX),
                   "could not bind the delivery headroom budget");
        sbuf_t *buf = bufferpoolGetBestFit(fixture.env.pool, limit + excess, 0);
        sbufSetLength(buf, limit + excess);
        lineRef(fixture.line);
        tunnelNextUpstreamPayload(fixture.prev, fixture.line, buf);
        if (excess == 0)
        {
            twfRequire(lineIsAlive(fixture.line) && tunnelInputBytes(fixture.ctp, fixture.line, true) == limit &&
                           tunnelInputHeld(fixture.ctp, fixture.line, true),
                       "CTP missed the exact limit or failed to Block");
            buf = bufferpoolGetSmallBuffer(fixture.env.pool);
            sbufSetLength(buf, 1);
            tunnelNextUpstreamPayload(fixture.prev, fixture.line, buf);
            twfRequire(tunnelInputBytes(fixture.ctp, fixture.line, true) == limit &&
                           lineQueuedPayloadCount(fixture.line, true) == 1,
                       "CTP admitted another write past a closed gate");
            tunnelFailLine(fixture.ctp, fixture.line);
        }
        twfRequire(! lineIsAlive(fixture.line) && ! fixture.owner_finish_calls,
                   "CTP lost a required write but reported an ordinary Finish");
        twfReleaseObservedLine(fixture.line);
        fixture.line = NULL;
        bufferbudgetAssertEmpty(&budget);
        twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "CTP overflow leaked its PCB");
        ctpFixtureTeardown(&fixture);
    }
    g_pool_size = 4096;
}

static void caseTerminalPayloadReentry(void)
{
    twfSetCase("CTP terminal reconciliation closes during payload continuation");
    tosResetProcessApi(true);
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t baseline = ctpTcpPcbUsed();
    discard        ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t  *ls = lineGetState(fixture.line, fixture.ctp);
    enterEngine();
    twfRequire(ctpRequiredControlRefusedLocked(fixture.ctp, ls, "test refusal"), "producer not detached");
    leaveEngine();
    sbuf_t *buf = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(buf, 1);
    /* No test reference masks the source freeing the line in the nested Finish. */
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, buf);
    twfRequireEqualU32(fixture.owner_finish_calls, 0, "terminal payload reported successful closure");
    fixture.line = NULL;
    twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "terminal payload leaked PCB");
    ctpFixtureTeardown(&fixture);
}

static void caseStopOrdering(bool node_first)
{
    twfSetCase(node_first ? "CTP drains before borrowed-line source" : "source drains before CTP");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t baseline = ctpTcpPcbUsed();
    discard        ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t  *ls  = lineGetState(fixture.line, fixture.ctp);
    sbuf_t        *buf = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(buf, 19);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, buf);
    twfRequire(tunnelInputBytes(fixture.ctp, fixture.line, true) == 19, "pending setup failed");
    ctpTunnelOnQuiesceRequest(fixture.ctp);
    if (node_first)
    {
        ctpTunnelOnWorkerStop(fixture.ctp, 0);
        twfRequire(ls->tcp_pcb == NULL && ls->tunnel == fixture.ctp, "node drain lost borrowed state");
        twfRequire(tunnelInputBytes(fixture.ctp, fixture.line, true) == 19,
                   "node drain released source-owned pending lifetime");
        twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "node drain retained PCB");
        twfRequire(lineIsAlive(fixture.line), "node drain destroyed borrowed line");
    }
    lineRef(fixture.line);
    tunnelCloseFrom(fixture.prev, fixture.line);
    twfRequire(fixture.owner_finish_calls == 0, "source Finish was reflected");
    twfRequireLineStateZeroed(fixture.line, fixture.ctp, "source Finish retained state");
    twfRequire(! lineIsAlive(fixture.line), "source close retained the carrier");
    lineUnref(fixture.line);
    fixture.line = NULL;
    if (! node_first)
        ctpTunnelOnWorkerStop(fixture.ctp, 0);
    twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "stop order retained PCB");
    ctpFixtureTeardown(&fixture);
}

static sbuf_t *sendBuffer(ctp_fixture_t *fixture, uint32_t offset, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->env.pool, length, 0);
    sbufSetLength(buf, length);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = sendByte(offset + i);
    return buf;
}

static void observeWriteCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    ++write_cleanups;
    ctpCleanupLine(t, line, reason);
}

static void checkStoppedWrite(tunnel_t *bridge, line_t *line, uint32_t acknowledged)
{
    ctp_lstate_t *ls = lineGetState(line, bridge);
    twfRequire(ls->tcp_pcb->lastack == acknowledged &&
                   tunnelInputBytes(bridge, line, true) == kWriteSize - acknowledged,
               "CTP lost the ACK or changed the unwritten suffix");
}

static struct tcp_pcb *ctpAttachWritePeer(ctp_fixture_t *fixture, ctp_netif_ctx_t *ctx, write_peer_t *peer)
{
    struct tcp_pcb *pcb = ctpAttachTestPcb(fixture, 0);
    ctp_lstate_t   *ls  = lineGetState(fixture->line, fixture->ctp);
    enterEngine();
    ls->netif_ctx = ctx;
    ls->connected = true;
    attachWritePeer(peer, &ctx->netif, pcb);
    ls->flow_key = (ctp_flow_key_t) {.local_addr_network  = ip_2_ip4(&pcb->local_ip)->addr,
                                     .remote_addr_network = ip_2_ip4(&pcb->remote_ip)->addr,
                                     .local_port          = pcb->local_port,
                                     .remote_port         = pcb->remote_port,
                                     .protocol            = IP_PROTO_TCP};
    twfRequire(ctpFlowRegister(fixture->ctp, ls, pcb, IP_PROTO_TCP), "CTP flow registration failed");
    leaveEngine();
    g_submit_expectation = kCtpSubmitLive;
    return pcb;
}

static void runSegmentedWrite(bridge_close_mode_t mode, bridge_ack_time_t timing)
{
    ctp_fixture_t *fixture = g_fixture;
    ctp_tstate_t  *ts      = tunnelGetState(fixture->ctp);
    if (! fixture->line)
    {
        fixture->line = lineCreateForTunnel(fixture->prev, 0);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
        tunnelNextUpstreamInit(fixture->prev, fixture->line);
    }
    ctp_netif_ctx_t ctx  = {.engine = fixture->engine, .tunnel = fixture->ctp};
    write_peer_t    peer = {0};
    struct tcp_pcb *pcb  = ctpAttachWritePeer(fixture, &ctx, &peer);
    ctp_lstate_t   *ls   = lineGetState(fixture->line, fixture->ctp);
    if (mode == kFullDrainInventory)
        twfRequire(ctpDrainBudgetReserve(ts, kCtpMaxDrainBytesTotal), "could not prefill the drain budget");
    for (unsigned i = 0; i < kWriteCount; ++i)
        tunnelNextUpstreamPayload(fixture->prev, fixture->line, sendBuffer(fixture, i * kWriteSize, kWriteSize));
    twfRequire(peer.received > 0 && peer.received < kWriteSize && ls->write_blocked && ls->write_poll_armed,
               "CTP initial write did not make partial progress");
    const uint32_t before = fixture->trace.prev_payload_bytes;
    if (mode == kPeerFinWithTail)
    {
        enterEngine();
        pcb->rcv_wnd -= 2;
        ls->rx_uncredited = 2;
        leaveEngine();
        stageReadBeforeFin(fixture->ctp, fixture->prev, fixture->line, false, ctpDeliverPayloadTask);
        twfRequire(fixture->trace.prev_payload_bytes == before + 1 && ls->rx_uncredited == 2 &&
                       ls->receive_credit.tail && sbufGetLength(ls->receive_credit.tail) == 1,
                   "CTP failed to retain the unsubmitted suffix");
    }
    drainSegmentedWrites(
        mode, timing, &peer, &ctx.netif, pcb, fixture->engine, fixture->line, fixture->ctp, fixture->prev, true);
    if (mode == kPeerFinWithTail)
        twfRequire(fixture->trace.prev_payload_bytes == before + 1 + (timing == kAckBeforeDeadline),
                   "CTP lost or duplicated the receive suffix at peer FIN");
    fixture->line = NULL;
    twfRequire(fixture->owner_finish_calls ==
                   ((mode == kPeerFin || mode == kPeerFinWithTail) && timing == kAckBeforeDeadline),
               "CTP reflected Finish or announced success after output loss");
    if (mode == kFullDrainInventory)
        ctpDrainBudgetRelease(ts, kCtpMaxDrainBytesTotal);
    twfRequireNoLeakedBuffers();
    enterEngine();
    ctpTcpDrainDestroyNetif(&ctx);
    netif_remove(&ctx.netif);
    leaveEngine();
    twfRequire(ts->drain_count == 0 && ts->drain_bytes == 0 && ctpTcpPcbUsed() == 0 &&
                   ctp_flow_map_t_size(&ts->flows) == ts->tomb_count &&
                   ts->tomb_count == ((mode == kPeerFin || mode == kPeerFinWithTail) && timing == kAckBeforeDeadline),
               "CTP leaked drain resources");
}

static void caseSegmentPressure(bridge_close_mode_t mode)
{
    twfSetCase("CTP copies a prefix under segment pressure and drains the ordered suffix after Finish");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    fixture.ctp->onLineCleanup = observeWriteCleanup;
    runWriteCases(mode);
    ctpFixtureTeardown(&fixture);
}

/* Drive the real return path, including routing and owner revalidation.
 * The peer starts at sequence zero and consumes one sequence number for FIN. */
static void returnWriteAck(ctp_fixture_t *fixture, uint32_t ack, uint16_t window, bool fin)
{
    ctp_tstate_t *ts  = tunnelGetState(fixture->ctp);
    sbuf_t       *buf = bufferpoolGetSmallBuffer(fixture->env.pool);
    sbufSetLength(buf, kWriteAckSize);
    makeWriteAck(sbufGetMutablePtr(buf), fin ? 0 : 1, ack, window, fin);
    tunnelDownstreamPayload(fixture->ctp, fixture->packet_line, buf);
    twfRequire(ts->handoff_budget->entries == 1, "CTP dropped a closing flow's return packet");
    // FIN queues the normal-line close behind the owner injection.
    for (unsigned i = 0; i < 3; ++i)
        discard wloopProcessEvents(fixture->env.loop, 0);
    twfRequire(ts->handoff_budget->entries == 0, "CTP retained a closing flow's return packet");
}

/* Populate only the registry side of unrelated completed drains. Each
 * retirement goes through the production ring, including its eviction rule. */
static void cycleTombstones(tunnel_t *t, ctp_flow_key_t key)
{
    ctp_tstate_t *ts = tunnelGetState(t);
    enterEngine();
    for (unsigned i = 0; i < kCtpMaxTombstones; ++i)
    {
        key.local_port = (uint16_t) (10000 + i);
        rwlockWriteLock(&ts->flows_lock);
        const ctp_flow_entry_t entry = {
            .generation = ++ts->next_generation, .protocol = IP_PROTO_TCP, .draining = true};
        twfRequire(ctp_flow_map_t_insert(&ts->flows, key, entry).inserted, "duplicate retirement in CTP fixture");
        rwlockWriteUnlock(&ts->flows_lock);
        ctpFlowRetireDrainLocked(t, &key, entry.generation, true);
    }
    leaveEngine();
    twfRequire(ts->tomb_count == kCtpMaxTombstones, "CTP fixture failed to fill the retirement ring");
}

typedef enum
{
    kPeerClosesFirst,
    kSimultaneousClose,
    kWindowStaysClosed
} closing_route_t;

static void caseClosingRoute(closing_route_t mode)
{
    const bool local_first = mode == kSimultaneousClose;
    twfSetCase(local_first ? "CTP preserves simultaneous close routing under tombstone pressure"
                           : "CTP preserves a peer-first close under tombstone pressure");
    if (mode == kWindowStaysClosed)
        twfSetCase("CTP expires an unacknowledged upload after peer FIN");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    openWritePeerMessages();
    ctp_netif_ctx_t      ctx        = {.engine = fixture.engine, .tunnel = fixture.ctp};
    ctp_netif_ctx_t     *netifs[]   = {&ctx};
    write_peer_t         peer       = {0};
    struct tcp_pcb      *pcb        = ctpAttachWritePeer(&fixture, &ctx, &peer);
    ctp_tstate_t        *ts         = tunnelGetState(fixture.ctp);
    ctp_lstate_t        *ls         = lineGetState(fixture.line, fixture.ctp);
    const ctp_flow_key_t key        = ls->flow_key;
    const uint64_t       generation = ls->generation;
    fixture.ctp->fnPayloadD         = ctpTunnelDownstreamPayload;
    ts->handoff_budget              = ctpHandoffBudgetCreate(kCtpHandoffMaxBytes, kCtpHandoffMaxEntries);
    twfRequire(ts->handoff_budget != NULL, "CTP handoff budget unavailable");
    ts->source_ip.addr = key.local_addr_network;
    ts->netifs         = netifs;
    ctx.added          = true;
    enterEngine();
    // Use the advertised window as the only gate on this synthetic peer.
    twfRequire(tcp_set_congestion_control(pcb, TCP_CC_CLASSIC) == ERR_OK, "could not select classic TCP");
    pcb->snd_wnd = 0;
    leaveEngine();
    write_clock_ms = __real_getHRTimeUs() / 1000U + 1;
    lineRef(fixture.line);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, sendBuffer(&fixture, 0, kWriteTotal));
    twfRequire(! peer.received && ! tunnelInputBytes(fixture.ctp, fixture.line, true),
               "CTP upload did not fit entirely in the closed-window TCP queue");
    if (local_first)
        tunnelCloseFrom(fixture.prev, fixture.line);
    returnWriteAck(&fixture, 0, 0, true);
    twfRequire(fixture.owner_finish_calls == ! local_first && ! peer.received && ! peer.finished,
               "CTP reflected Finish or sent through a closed window");
    twfReleaseObservedLine(fixture.line);
    fixture.line = NULL;

    if (mode == kWindowStaysClosed)
    {
        peer.expect_reset = true;
        enterEngine();
        write_clock_ms += kCtpCloserPeerCloseTimeoutMs - 1;
        tcp_slowtmr();
        twfRequire(ts->drain_count == 1 && ! peer.resets, "CTP aborted before the close deadline");
        ++write_clock_ms;
        tcp_slowtmr();
        leaveEngine();
        twfRequire(peer.resets == 1 && ! peer.finished && ! ctpFlowStillOwns(fixture.ctp, &key, generation, 0),
                   "CTP missed the close deadline or kept a failed upload routable");
    }
    else
    {
        cycleTombstones(fixture.ctp, key);
        twfRequire(ctpFlowStillOwns(fixture.ctp, &key, generation, 0), "CTP evicted the route for unsent data");
        returnWriteAck(&fixture, 0, TCP_MSS, false);
        twfRequire(peer.received == TCP_MSS && ! peer.finished, "CTP ignored the reopened window");
        returnWriteAck(&fixture, peer.received, UINT16_MAX, false);
        twfRequire(peer.received == kWriteTotal && peer.finished && ! peer.resets && ts->drain_count == 1,
                   "CTP lost data, FIN or routing before the last payload ACK");
        returnWriteAck(&fixture, peer.received + 1, UINT16_MAX, false);
        twfRequire(! peer.resets && ctp_flow_map_t_size(&ts->flows) == ts->tomb_count &&
                       ctpFlowStillOwns(fixture.ctp, &key, generation, 0),
                   "CTP did not retire the acknowledged upload gracefully");
    }
    write_clock_ms = 0;
    twfRequire(! ctx.drains && ! ts->drain_count && ! ts->drain_bytes, "CTP leaked a closer");
    enterEngine();
    netif_remove(&ctx.netif);
    leaveEngine();
    twfRequire(ctpTcpPcbUsed() == 0, "CTP leaked the closing PCB");
    ts->netifs = NULL;
    ctpDestroyLwipResources(fixture.ctp);
    closeWritePeerMessages();
    ctpFixtureTeardown(&fixture);
}

static void requireQueuedBytes(struct tcp_pcb *pcb, uint32_t expected)
{
    uint32_t offset = 0;
    for (struct tcp_seg *seg = pcb->unsent; seg != NULL; seg = seg->next)
    {
        uint8_t bytes[TCP_MSS];
        twfRequire(seg->len <= sizeof(bytes), "CTP queued an oversized segment");
        twfRequire(pbuf_copy_partial(seg->p, bytes, seg->len, seg->p->tot_len - seg->len) == seg->len,
                   "could not inspect CTP queued bytes");
        for (uint32_t i = 0; i < seg->len; ++i)
            twfRequire(bytes[i] == sendByte(offset + i), "CTP changed, duplicated or reordered FIFO bytes");
        offset += seg->len;
    }
    twfRequireEqualU32(offset, expected, "CTP admitted the wrong byte count");
}

/* Exercise a full flush, sustained refusal from the second write and zero
 * send capacity with a 100 KiB FIFO head and a distinct follower. */
static void caseScaledSendCapacity(unsigned mode)
{
    twfSetCase("CTP drains scaled TCP capacity, preserves refused prefix and resumes FIFO");
    enum
    {
        length = 100U * 1024U,
        later  = 3333U
    };
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb      = ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t   *ls       = lineGetState(fixture.line, fixture.ctp);
    ls->connected            = true;
    enterEngine();
    twfRequire(pcb->snd_buf == 2U * 1024U * 1024U, "CTP test lost normal scaled send capacity");
    pcb->state       = ESTABLISHED;
    pcb->mss         = TCP_MSS;
    pcb->snd_wnd_max = TCP_WND;
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 1);
    TCP_REG_ACTIVE(pcb);
    tcp_nagle_disable(pcb);
    if (mode == 2)
        pcb->snd_buf = 0;
    tcp_write_calls = tcp_output_calls = 0;
    tcp_write_fail_from                = mode == 1 ? 2 : 0;
    leaveEngine();
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, sendBuffer(&fixture, 0, length));
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, sendBuffer(&fixture, length, later));
    enterEngine();
    tcp_write_fail_from                = 0;
    if (mode == 1)
        twfRequire(tcp_write_calls <= 1 + 16, "CTP exceeded the prefix retry bound");
    if (mode == 2)
        twfRequire(tcp_write_calls == 0, "CTP attempted a write without send capacity");
    const uint32_t admitted = mode == 0 ? length + later : mode == 1 ? UINT16_MAX : 0;
    requireQueuedBytes(pcb, admitted);
    twfRequire(tcp_output_calls == (mode == 0       ? 2U
                                    : admitted != 0 ? 1U
                                                    : 0U),
               "CTP did not output each successful delivery exactly once");
    if (mode == 0)
        twfRequire(! ls->write_blocked && ! ls->write_poll_armed &&
                       ! tunnelInputHasItem(fixture.ctp, fixture.line, true) && tcp_write_calls == 3,
                   "CTP stopped solely at the 16-bit write boundary");
    else
    {
        twfRequire(ls->write_blocked && ls->write_poll_armed &&
                       tunnelInputBytes(fixture.ctp, fixture.line, true) == length - admitted &&
                       lineQueuedPayloadCount(fixture.line, true) == 1 &&
                       lineInputCost(fixture.line, true).bytes == length - admitted + later,
                   "CTP lost a blocked suffix or delivered its follower too early");
        if (mode == 2)
            pcb->snd_buf = 2U * 1024U * 1024U;
        leaveEngine();
        runBridgeTask(fixture.ctp, fixture.line, ctpResumeWriteTask);
        enterEngine();
        requireQueuedBytes(pcb, length + later);
        twfRequire(! ls->write_blocked && ! ls->write_poll_armed &&
                       ! tunnelInputHasItem(fixture.ctp, fixture.line, true),
                   "CTP retry retained pressure or queued storage");
    }
    leaveEngine();
    twfRequireNoLeakedBuffers();
    ctpCloseFixtureLine(&fixture);
    twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "CTP scaled send test leaked its PCB");
    ctpFixtureTeardown(&fixture);
}

typedef struct credit_output_s
{
    unsigned attempts, acknowledgments;
    uint32_t acknowledgment;
    uint16_t window;
    bool     fail_once;
} credit_output_t;

static err_t recordCreditOutput(struct netif *netif, struct pbuf *packet, const ip4_addr_t *destination)
{
    discard          destination;
    credit_output_t *output = netif->state;
    uint8_t          header[40];
    twfRequire(wwLwipEngineCurrent() == g_fixture->engine, "CTP credit output escaped its owner engine");
    twfRequire(pbuf_copy_partial(packet, header, sizeof(header), 0) == sizeof(header),
               "CTP credit output omitted IPv4/TCP headers");
    if (header[33] == TCP_ACK)
    {
        ++output->attempts;
        if (output->fail_once)
        {
            output->fail_once = false;
            return ERR_IF;
        }
        ++output->acknowledgments;
        output->acknowledgment = GET_BE32(header + 28);
        output->window         = GET_BE16(header + 34);
    }
    return ERR_OK;
}

static err_t initCreditNetif(struct netif *netif)
{
    netif->name[0] = 'c';
    netif->name[1] = 'r';
    netif->mtu     = 1500;
    netif->output  = recordCreditOutput;
    return ERR_OK;
}

static input_result_t closeDuringDelivery(tunnel_t *prev, line_t *line, input_t *input)
{
    inputDrop(input);
    tunnelCloseFrom(prev, line);
    return kInputReady;
}

static void caseOwnerClosesDuringDelivery(void)
{
    twfSetCase("CTP delivery must not credit a borrower retired by the owner");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    fixture.prev->fnPayloadD = closeDuringDelivery;
    ctp_lstate_t *ls         = lineGetState(fixture.line, fixture.ctp);
    sbuf_t       *buf        = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(buf, 31);
    ls->rx_uncredited = 31;

    // Model the scheduler's reference across the callback and its reverse Finish.
    lineRef(fixture.line);
    runBridgeDelivery(fixture.ctp, fixture.line, ctpDeliverPayloadTask, buf);
    twfRequire(! lineIsAlive(fixture.line) && ! fixture.owner_finish_calls,
               "owner Finish did not retire the borrowed flow exactly once");
    twfRequireLineStateZeroed(fixture.line, fixture.ctp, "delivery restored credit on a retired flow");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 1, "delivery retained an extra reference after Finish");
    lineUnref(fixture.line);
    fixture.line = NULL;
    ctpFixtureTeardown(&fixture);
}

static void receiveFeedback(tunnel_t *prev, line_t *line)
{
    discard prev;
    discard line;
}

static input_result_t pauseAfterTurn(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < 65; ++i)
        tunnelPrevDownstreamEst(g_fixture->ctp, line);
    tunnelHoldPressure(prev, line, false);
    return kInputReady;
}

static void pauseUdpEst(tunnel_t *prev, line_t *line)
{
    twfPrevEst(prev, line);
    tunnelHoldPressure(prev, line, false);
    tunnelReleaseDownstreamInput(prev, line);
}

static void runUdpEstAndPayload(wevent_t *event)
{
    ctp_fixture_t *f = weventGetUserdata(event);
    runBridgeTask(f->ctp, f->line, ctpEstablishedTask);
    runBridgeDelivery(f->ctp, f->line, ctpDeliverPayloadTask, bufferpoolGetSmallBuffer(f->env.pool));
    twfRequire(f->trace.prev_est == 1, "CTP missed Est");
}

static void receiveWhileBusy(void *context)
{
    ctp_fixture_t *f = context;
    tunnelPrevDownstreamPayload(f->ctp, f->line, bufferpoolGetSmallBuffer(f->env.pool));
}

static void caseUdpEstFeedback(void)
{
    twfSetCase("CTP samples UDP pressure at arrival and private delivery");
    ctp_fixture_t f;
    ctpFixtureSetupWithKind(&f, kCtpLineKindUdp, false);
    f.prev->fnEstD   = pauseUdpEst;
    ctp_lstate_t *ls = lineGetState(f.line, f.ctp);
    ls->connected    = true;
    lineRef(f.line);
    wevent_t event = {.cb = runUdpEstAndPayload, .userdata = &f};
    twfRequire(wloopPostEvent(f.env.loop, &event) && wloopProcessEvents(f.env.loop, 0) >= 0, "UDP carrier wake failed");
    twfRequire(! tunnelConsumerPaused(f.ctp, f.line, false) && f.trace.prev_payload == 1,
               "CTP latched transient Est pressure");
    tunnelHoldPressure(f.prev, f.line, false);
    runBridgeDelivery(f.ctp, f.line, ctpDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(f.trace.prev_payload == 1, "CTP admitted a datagram under pressure");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    wloopEnterOperation();
    twfSubmitWhileBusy(NULL, f.prev, f.line, false, receiveWhileBusy, &f);
    runBridgeDelivery(f.ctp, f.line, ctpDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(lineQueuedPayloadCount(f.line, false) == 1 && ls->udp_ingress, "CTP lost its private suffix");
    tunnelHoldPressure(f.prev, f.line, false);
    runBridgeDelivery(f.ctp, f.line, ctpDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(! ls->udp_ingress, "CTP retained a private suffix after observing pressure");
    wloopLeaveOperation(f.env.loop);
    tunnelReleaseDownstreamInput(f.prev, f.line);
    twfRequire(f.trace.prev_payload == 2, "CTP dropped the admitted datagram or replayed input held during Pause");
    lineUnref(f.line);
    ctpCloseFixtureLine(&f);
    ctpFixtureTeardown(&f);
}

static void caseUdpTasksAfterQuiesceRequest(void)
{
    twfSetCase("CTP suppresses late UDP Est and Payload while the worker still admits tasks");
    ctp_fixture_t f;
    ctpFixtureSetupWithKind(&f, kCtpLineKindUdp, false);
    ctp_lstate_t *ls = lineGetState(f.line, f.ctp);
    ls->connected    = true;
    lineRef(f.line);
    ctpTunnelOnQuiesceRequest(f.ctp);
    runBridgeTask(f.ctp, f.line, ctpEstablishedTask);
    runBridgeDelivery(f.ctp, f.line, ctpDeliverPayloadTask, bufferpoolGetSmallBuffer(f.env.pool));
    twfRequire(! f.trace.prev_est && ! f.trace.prev_payload && lineCanStartWork(f.line, f.ctp),
               "late UDP tasks notified the source or retired its borrowed slot");
    tunnelCloseFrom(f.prev, f.line);
    twfReleaseObservedLine(f.line);
    f.line = NULL;
    ctpFixtureTeardown(&f);
}

static void casePausedUdpReadAtDeadline(void)
{
    twfSetCase("CTP checks the borrowed line deadline before discarding paused UDP input");
    ctp_fixture_t f;
    ctpFixtureSetupWithKind(&f, kCtpLineKindUdp, false);
    ctp_lstate_t *ls = lineGetState(f.line, f.ctp);
    enterEngine();
    ls->udp_pcb = udp_new_ip_type(IPADDR_TYPE_V4);
    twfRequire(ls->udp_pcb != NULL, "CTP could not allocate a UDP PCB");
    udp_recv(ls->udp_pcb, ctpUdpRecvCallback, ls);
    ls->connected = true;
    leaveEngine();

    tunnelHoldPressure(f.prev, f.line, false);
    tunnelHoldUpstreamInput(f.ctp, f.line);
    tunnelNextUpstreamPayload(f.prev, f.line, bufferpoolGetSmallBuffer(f.env.pool));
    lineRef(f.line);
    wloopEnterOperation();
    tunnelCloseFrom(f.prev, f.line);
    // The closing edge has withdrawn pressure before the deadline sweep.
    twfRequire(! tunnelConsumerPaused(f.ctp, f.line, false) && lineCanStartWork(f.line, f.ctp) &&
                   lineHasCloseDeadline(f.line),
               "UDP close did not leave the receiver active");
    write_clock_ms = twfCloseDeadlineMS(f.line);
    enterEngine();
    struct pbuf *p = pbuf_alloc(PBUF_RAW, 1, PBUF_RAM);
    twfRequire(p != NULL, "CTP could not allocate the UDP reply");
    pbuf_ref(p);
    ls->udp_pcb->recv(ls, ls->udp_pcb, p, IP_ADDR_ANY, 1);
    twfRequire(p->ref == 1 && f.line->aborting && ! f.trace.prev_payload,
               "a paused UDP receive missed expiry or retained the datagram");
    pbuf_free(p);
    leaveEngine();
    wloopLeaveOperation(f.env.loop);
    write_clock_ms = 0;
    twfReleaseObservedLine(f.line);
    f.line = NULL;
    ctpFixtureTeardown(&f);
}

static void blockedEstReply(tunnel_t *prev, line_t *line)
{
    twfPrevEst(prev, line);
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(buf, 1);
    tunnelNextUpstreamPayload(prev, line, buf);
}

static void establishBeforeReply(wevent_t *event)
{
    ctp_fixture_t *fixture = weventGetUserdata(event);
    lineRef(fixture->line);
    runBridgeTask(fixture->ctp, fixture->line, ctpEstablishedTask);
    lineUnref(fixture->line);
    ctp_lstate_t *ls = lineGetState(fixture->line, fixture->ctp);
    twfRequire(tunnelConsumerPaused(fixture->prev, fixture->line, true) && ! ls->write_blocked &&
                   lineRunnableEventCount(fixture->line) == 1,
               "CTP released send pressure before its queued Est reply");
}

static void caseEstReplyKeepsWritePressure(void)
{
    twfSetCase("CTP Est reply blocks the send window before a pending Resume");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb      = ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t   *ls       = lineGetState(fixture.line, fixture.ctp);
    ls->connected = ls->write_blocked = true;
    tunnelHoldUpstreamInput(fixture.ctp, fixture.line);
    enterEngine();
    pcb->snd_buf = 0;
    leaveEngine();
    fixture.prev->fnEstD = blockedEstReply;
    wevent_t event       = {.cb = establishBeforeReply, .userdata = &fixture};
    twfRequire(wloopPostEvent(fixture.env.loop, &event) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "could not run the CTP Est wake");
    twfRequire(tunnelConsumerPaused(fixture.prev, fixture.line, true) && ls->write_blocked &&
                   tunnelInputHeld(fixture.ctp, fixture.line, true) &&
                   tunnelInputBytes(fixture.ctp, fixture.line, true) == 1 && strcmp(fixture.trace.seq, "e") == 0,
               "CTP Est emitted a stale Resume or duplicate Pause");
    enterEngine();
    pcb->state       = ESTABLISHED;
    pcb->mss         = TCP_MSS;
    pcb->snd_wnd_max = TCP_WND;
    pcb->snd_buf     = TCP_SND_BUF;
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 1);
    TCP_REG_ACTIVE(pcb);
    leaveEngine();
    runBridgeTask(fixture.ctp, fixture.line, ctpResumeWriteTask);
    twfRequire(! tunnelConsumerPaused(fixture.prev, fixture.line, true) && ! ls->write_blocked &&
                   ! tunnelInputHeld(fixture.ctp, fixture.line, true) && strcmp(fixture.trace.seq, "e") == 0,
               "CTP did not resume exactly once on final drain");
    ctpCloseFixtureLine(&fixture);
    ctpFixtureTeardown(&fixture);
}

static void resumeThenPause(wevent_t *event)
{
    ctp_fixture_t *fixture = weventGetUserdata(event);
    tunnelReleaseDownstreamInput(fixture->prev, fixture->line);
    tunnelHoldPressure(fixture->prev, fixture->line, false);
}

static void caseCreditHeldAtHandoff(bool parked)
{
    twfSetCase("CTP pending credit survives a dispatch yield and a renewed hold");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb      = ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t   *ls       = lineGetState(fixture.line, fixture.ctp);
    fixture.prev->fnEstD     = receiveFeedback;
    fixture.prev->fnPayloadD = pauseAfterTurn;
    ls->rx_uncredited        = 31;
    ls->write_blocked        = true;
    ctpApplyWriteBackpressure(fixture.ctp, fixture.line);
    enterEngine();
    pcb->rcv_wnd -= ls->rx_uncredited;
    leaveEngine();
    sbuf_t *buf = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(buf, 31);
    if (parked)
        tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    lineRef(fixture.line);
    runBridgeDelivery(fixture.ctp, fixture.line, ctpDeliverPayloadTask, buf);
    lineUnref(fixture.line);
    // The writer can release its hold while the receive side still owes
    // credit for a parked handoff or a Pause beyond this worker turn.
    ls->write_blocked = false;
    ctpApplyWriteBackpressure(fixture.ctp, fixture.line);
    twfRequire(! tunnelConsumerPaused(fixture.prev, fixture.line, true) && ls->rx_uncredited == 31,
               "CTP coupled the two pressure directions");
    if (parked)
    {
        twfRequire(! tunnelDispatchHasRunnableEntries(fixture.line) && tunnelPayloadPending(fixture.line, false) &&
                       ls->rx_uncredited == 31,
                   "CTP returned receive credit for a parked payload");
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    }
    twfRequire(lineRunnableEventCount(fixture.line) != 0 && ls->rx_uncredited == 31,
               "CTP returned credit ahead of queued feedback");
    for (unsigned i = 0; i < 4; ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(tunnelConsumerPaused(fixture.ctp, fixture.line, false) && ls->rx_uncredited == 31 &&
                   ls->receive_credit.pending == 31,
               "CTP missed a late Pause or duplicated credit");
    wevent_t transient = {.cb = resumeThenPause, .userdata = &fixture};
    twfRequire(wloopPostEvent(fixture.env.loop, &transient) && wloopProcessEvents(fixture.env.loop, 0) >= 0,
               "could not run the CTP transient Resume wake");
    twfRequire(tunnelConsumerPaused(fixture.ctp, fixture.line, false) && ls->rx_uncredited == 31 &&
                   ls->receive_credit.pending == 31,
               "CTP transient Resume published receive credit");
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    twfRequire(! tunnelConsumerPaused(fixture.ctp, fixture.line, false) && ls->rx_uncredited == 0 &&
                   ls->receive_credit.pending == 0,
               "CTP Resume did not settle credit");
    ctpCloseFixtureLine(&fixture);
    ctpFixtureTeardown(&fixture);
}

static input_result_t checkReceivePiece(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
    discard        prev;
    const uint32_t length = sbufGetLength(buf);
    twfRequire(length <= kTunnelPayloadHandoffBytes, "CTP exceeded a stream handoff");
    const uint8_t *bytes = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == (uint8_t) ((g_fixture->received + i) >> 15), "CTP reordered accepted receive data");
    g_fixture->received += length;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void caseParkedWindow(bool close)
{
    twfSetCase("CTP keeps a full receive window behind a parked handoff");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    struct tcp_pcb *pcb      = ctpAttachTestPcb(&fixture, ctpTcpPcbUsed());
    ctp_lstate_t   *ls       = lineGetState(fixture.line, fixture.ctp);
    fixture.prev->fnPayloadD = checkReceivePiece;
    enterEngine();
    tcp_set_flags(pcb, TF_WND_SCALE);
    pcb->rcv_scale    = 7;
    pcb->rcv_wnd      = 0;
    ls->rx_uncredited = TCP_WND;
    leaveEngine();
    tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    lineRef(fixture.line);
    for (uint32_t i = 0; i < TCP_WND / 32768u; ++i)
    {
        sbuf_t *buf = bufferpoolGetBestFit(fixture.env.pool, 32768, 0);
        sbufSetLength(buf, 32768);
        memset(sbufGetMutablePtr(buf), i, 32768);
        runBridgeDelivery(fixture.ctp, fixture.line, ctpDeliverPayloadTask, buf);
        twfRequire(lineCanStartWork(fixture.line, fixture.ctp) && ls->rx_uncredited == TCP_WND && fixture.received == 0,
                   "CTP closed or credited the flow behind a parked handoff");
    }
    if (close)
    {
        enterEngine();
        discard ctpDetachFlowLocked(fixture.ctp, ls, false);
        leaveEngine();
        runBridgeTask(fixture.ctp, fixture.line, ctpCloseLineTask);
        twfRequire(! lineIsAlive(fixture.line) && ! fixture.owner_finish_calls && fixture.received == 0,
                   "CTP waited for the parked receive to finish after TCP reset");
        lineUnref(fixture.line);
        fixture.line = NULL;
        ctpFixtureTeardown(&fixture);
        return;
    }
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    for (unsigned i = 0; i < 4 && ls->rx_uncredited != 0; ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequire(fixture.received == TCP_WND && ls->rx_uncredited == 0 && pcb->rcv_wnd == TCP_WND,
               "CTP did not settle the receive window");
    lineUnref(fixture.line);
    ctpCloseFixtureLine(&fixture);
    ctpFixtureTeardown(&fixture);
}

static void caseReceiveCredit(uint32_t amount, bool expect_update, bool fail_once)
{
    twfSetCase("CTP Resume settles full-width credit and coalesces standalone window updates");
    ctp_fixture_t fixture;
    ctpFixtureSetup(&fixture);
    const uint32_t  baseline = ctpTcpPcbUsed();
    struct tcp_pcb *pcb      = ctpAttachTestPcb(&fixture, baseline);
    ctp_lstate_t   *ls       = lineGetState(fixture.line, fixture.ctp);
    credit_output_t output   = {0};
    struct netif    netif    = {0};
    enterEngine();
    ip4_addr_t local, mask, gateway;
    IP4_ADDR(&local, 192, 0, 2, 1);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gateway, 0, 0, 0, 0);
    twfRequire(netif_add(&netif, &local, &mask, &gateway, &output, initCreditNetif, ip_input) != NULL,
               "CTP credit fixture netif allocation failed");
    netif_set_up(&netif);
    netif_set_link_up(&netif);
    twfRequire(tcp_bind_netif_checked(pcb, &netif) == ERR_OK, "CTP credit fixture netif binding failed");
    IP_ADDR4(&pcb->local_ip, 192, 0, 2, 1);
    IP_ADDR4(&pcb->remote_ip, 192, 0, 2, 2);
    pcb->local_port         = 8000;
    pcb->remote_port        = 40000;
    pcb->state              = ESTABLISHED;
    pcb->mss                = TCP_MSS;
    pcb->rcv_nxt            = UINT32_MAX - 1000U;
    pcb->rcv_wnd            = TCP_WND - amount;
    pcb->rcv_ann_wnd        = pcb->rcv_wnd;
    pcb->rcv_ann_right_edge = pcb->rcv_nxt + pcb->rcv_wnd;
    pcb->rcv_scale          = 7;
    tcp_set_flags(pcb, TF_WND_SCALE);
    TCP_REG_ACTIVE(pcb);
    tcp_ack_now(pcb);
    twfRequire(tcp_output(pcb) == ERR_OK && output.acknowledgments == 1,
               "CTP credit fixture failed to advertise its initial window");
    const uint32_t initial_advertised_edge = pcb->rcv_advertised_edge;
    output                                 = (credit_output_t) {.fail_once = fail_once};
    ls->rx_uncredited                      = amount;
    leaveEngine();

    tunnelHoldPressure(fixture.prev, fixture.line, false);
    if (amount)
    {
        sbuf_t *buf = bufferpoolGetBestFit(fixture.env.pool, amount, 0);
        sbufSetLength(buf, amount);
        memoryZero(sbufGetMutablePtr(buf), amount);
        lineRef(fixture.line);
        runBridgeDelivery(fixture.ctp, fixture.line, ctpDeliverPayloadTask, buf);
        lineUnref(fixture.line);
        twfRequire(ls->receive_credit.pending > 0 && ls->rx_uncredited == amount,
                   "CTP did not retain the receive credit while held");
    }
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    twfRequire(! tunnelConsumerPaused(fixture.ctp, fixture.line, false) && ls->receive_credit.pending == 0 &&
                   ls->rx_uncredited == 0,
               "CTP Resume lost or duplicated returned receive credit");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, amount, "CTP lost a staged receive before release");
    twfRequireEqualU32(pcb->rcv_wnd, TCP_WND, "CTP release did not restore the full receive window");
    twfRequireEqualU32(output.acknowledgments,
                       expect_update ? 1 : 0,
                       "CTP Resume emitted artificial window updates for one returned amount");
    twfRequireEqualU32(output.attempts,
                       expect_update ? 1U + fail_once : 0,
                       "CTP Resume did not retry a refused window update exactly once");
    if (expect_update)
        twfRequire(output.acknowledgment == pcb->rcv_nxt && output.window == (TCP_WND >> 7),
                   "CTP Resume advertised an incomplete or incorrect final window");
    else
    {
        twfRequire(pcb->rcv_advertised_edge == initial_advertised_edge,
                   "CTP Resume published a wire advertisement without sending an ACK");
        if (amount != 0)
        {
            /* Suppressed small credit is still available to the next ordinary
             * ACK; no second credit return is needed to publish the full window. */
            enterEngine();
            tcp_ack_now(pcb);
            twfRequire(tcp_output(pcb) == ERR_OK, "CTP credit refresh ACK output failed");
            leaveEngine();
            twfRequireEqualU32(output.acknowledgments, 1, "CTP credit refresh emitted duplicate ACKs");
            twfRequireEqualU32(output.attempts, 1, "CTP credit refresh retried successful output");
            twfRequire(output.acknowledgment == pcb->rcv_nxt && output.window == (TCP_WND >> 7),
                       "CTP credit refresh omitted previously settled receive credit");
        }
    }
    ctpCloseFixtureLine(&fixture);
    enterEngine();
    netif_remove(&netif);
    leaveEngine();
    twfRequireEqualU32(ctpTcpPcbUsed(), baseline, "CTP credit fixture leaked its PCB");
    ctpFixtureTeardown(&fixture);
}

int main(void)
{
    twfRequire(lwipTestRuntimeInitialize(), "failed to initialize the lwIP random runtime");
    wwLwipEngineSharedInit();

    casePacketInit(false);
    casePacketInit(true);
    caseDialRefusal(false);
    caseDialRefusal(true);
    const uint32_t headroom_pool_sizes[] = {4096, 65536, 131072};
    for (size_t i = 0; i < ARRAY_SIZE(headroom_pool_sizes); ++i)
        casePendingBudgetAllowsOneReadOfHeadroom(headroom_pool_sizes[i], kRamProfileS1Memory, 2U * 1024U * 1024U);
    casePendingBudgetAllowsOneReadOfHeadroom(4U * 1024U * 1024U, kRamProfileL2Memory, 16U * 1024U * 1024U);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseScaledSendCapacity(mode);
    const struct
    {
        uint32_t amount;
        bool     update;
    } credit_amounts[] = {{0, false}, {16384, false}, {65535, false}, {65536, true}, {131072, true}, {TCP_WND, true}};
    caseOwnerClosesDuringDelivery();
    caseEstReplyKeepsWritePressure();
    caseUdpEstFeedback();
    caseUdpTasksAfterQuiesceRequest();
    casePausedUdpReadAtDeadline();
    caseCreditHeldAtHandoff(false);
    caseCreditHeldAtHandoff(true);
    caseParkedWindow(false);
    caseParkedWindow(true);
    for (size_t i = 0; i < ARRAY_SIZE(credit_amounts); ++i)
        caseReceiveCredit(credit_amounts[i].amount, credit_amounts[i].update, false);
    caseReceiveCredit(TCP_WND, true, true);
    caseTerminalPayloadReentry();
    caseStopOrdering(true);
    caseStopOrdering(false);
    caseOwnerRetryRefusalPublishesAndDrainsTerminalLine();
    caseRefusalWithoutOrderlyHandoffAborts();
    caseCreditedDeliveryRefusalTransfersBufferAndRetainsPbuf();
    caseClosingRoute(kPeerClosesFirst);
    caseClosingRoute(kSimultaneousClose);
    caseClosingRoute(kWindowStaysClosed);

    wwLwipEngineSharedCleanup();
    startLimitedStack();
    for (bridge_close_mode_t mode = kApplicationFinish; mode <= kFullDrainInventory; ++mode)
        caseSegmentPressure(mode);
    wwLwipEngineSharedCleanup();
    lwipTestRuntimeCleanup();
    puts("connectiontopackets_schedule_rejection_test: all cases passed");
    return 0;
}
