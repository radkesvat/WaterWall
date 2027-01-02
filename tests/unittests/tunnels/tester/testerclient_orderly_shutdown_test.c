/*
 * Covers: testerclient orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: casePacketResponseMismatch, caseStreamResponseMismatch, caseRefusedHandoffAborts,
 * caseSynchronousStartRefusalPropagatesStartupStatus,
 * caseAcceptedQueuedTimerAdmissionClosureUsesCleanup, casePacketStartRefusalDoesNotArmWatchdog,
 * caseDelayedPacketStartRefusalDoesNotArmWatchdog, normal-line startup after Init; the driver
 * lists the remaining cases
 * CTest: waterwall.testerclient_orderly_shutdown_test_unit
 * Organization: Stream and packet modes use the same scheduling/process guards and owner inventory
 * fixture. The mode matrix keeps refusal, watchdog and drain outcomes comparable.
 */
/*
 * TesterClient runtime-verdict failure injection.
 *
 * TesterClient mixes two policies that used to look identical in the source. A
 * peer that answers with the wrong bytes is a valid runtime verdict: the driver
 * recycles the buffer it still owns, requests an orderly shutdown and returns.
 * A payload generator asked for a payload its own validated configuration can
 * never produce is broken internal state and must hard-abort instead.
 *
 * These cases prove both, plus the refused-worker-0 handoff that is the only
 * reason a verdict may ever reach abortProgramNow().
 */
#include "TesterClient/interface.h"
#include "TesterClient/structure.h"
#include "fixtures/payload_gate.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

#include "ev_memory.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_shutdown.h"
#include "startup.h"
#include "wloop_internal.h"

enum
{
    kTestLargeBufferSize = 1 << 21, // the largest TesterClient stream chunk is 2 MiB
    // Packet mode validates the small-buffer size against the maximum packet
    // length before it hands out any buffer.
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    kTestChunkCount      = 3,
};

typedef struct testerclient_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *tester;
    tunnel_t        *next;
    line_t          *line;
} testerclient_fixture_t;

static bool         fail_next_line_task;
static bool         fail_next_delayed_line_task;
static bool         forbid_delayed_line_task;
static bool         forbid_delayed_line_task_after_refusal;
static unsigned int delayed_line_task_submissions;
static unsigned int request_line_task_submissions;
static unsigned int delayed_request_submissions;
static uint32_t     last_request_delay_ms;

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __real_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
void                      testerclientStartWorkerTestInvoke(worker_t *worker, tunnel_t *t);

// The completion sweep must not schedule an extra task through either API.
line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    return __wrap_lineScheduleDelayedTask(line, task, 0, t, on_cancel);
}

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel)
{
    if (task == testerclientWatchdogTask && ! line->is_packet_line)
        twfRequire(! tunnelDispatchCanStartRoot(line), "request startup left the creator frame before the watchdog");
    if (delay_ms)
    {
        ++delayed_line_task_submissions;
        if (task == testerclientRequestSendTask)
        {
            ++delayed_request_submissions;
            last_request_delay_ms = delay_ms;
        }
        twfRequire(! forbid_delayed_line_task, "TesterClient armed a watchdog after request admission failed");
    }
    else if (task == testerclientRequestSendTask)
        ++request_line_task_submissions;

    bool *fail = delay_ms ? &fail_next_delayed_line_task : &fail_next_line_task;
    if (! *fail)
        return __real_lineScheduleDelayedTask(line, task, delay_ms, t, on_cancel);

    *fail = false;
    lineRef(line);
    if (on_cancel != NULL)
        on_cancel(t, line, delay_ms ? kLineTaskCancelAdmissionClosed : kLineTaskCancelEnqueueFailure);
    lineUnref(line);
    if (forbid_delayed_line_task_after_refusal)
        forbid_delayed_line_task = true;
    return kLineTaskSubmitRejectedSettled;
}

static void fixtureSetupPath(testerclient_fixture_t *fixture, bool packet_mode, tunnel_t *relay)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, kTestLargeBufferSize, kTestSmallBufferSize, 0);

    fixture->prev   = twfCreatePrevTunnel(&fixture->trace);
    fixture->tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(fixture->tester != NULL, "failed to create the TesterClient tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->tester);
    if (relay)
    {
        tunnelBind(fixture->tester, relay);
        tunnelBind(relay, fixture->next);
    }
    else
        tunnelBind(fixture->tester, fixture->next);

    testerclient_tstate_t *ts = tunnelGetState(fixture->tester);
    ts->chunk_count           = kTestChunkCount;
    ts->packet_mode           = packet_mode;
    ts->split_payload_burst   = kTesterClientSplitPayloadBurst;

    if (! packet_mode)
    {
        fixture->tester->onRetryUpstream = testerclientOnProduce;
    }
    fixture->tester->onLineCleanup = testerclientCleanup;
    fixture->tester->onProtocolProgress = testerclientBurstSettled;
    fixture->tester->fnFinishD     = testerclientTunnelDownstreamFinish;
    fixture->tester->fnPayloadD = testerclientTunnelDownstreamPayload;
    fixture->chain =
        relay ? twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->tester, relay, fixture->next}, 4, false)
              : twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->tester, fixture->next}, 3, packet_mode);
    fixture->line  = packet_mode ? fixture->chain->packet_lines[0] : twfObservedLine(fixture->tester);

    // Like testerclientStartLine(), publish either kind of line before Init can trigger Est.
    ts->workers[lineGetWID(fixture->line)].line = fixture->line;

    testerclient_lstate_t *ls = lineGetState(fixture->line, fixture->tester);
    testerclientLinestateInitialize(ls);
    ls->request_complete = true;
    if (packet_mode)
        ls->request_tx_index = ts->chunk_count;
    tunnelNextUpstreamInit(fixture->tester, fixture->line);
}

static void fixtureSetup(testerclient_fixture_t *fixture, bool packet_mode)
{
    fixtureSetupPath(fixture, packet_mode, NULL);
}

static void drainWorker(tunnel_t *tester)
{
    worker_t *worker = getCurrentWorker();
    twfBeginWorkerQuiesce(worker);
    twfDrainWorkerDispatch(worker);
    testerclientTunnelOnWorkerStop(tester, worker->wid);
}

static void fixtureTeardown(testerclient_fixture_t *fixture)
{
    if (lineIsAlive(fixture->line))
        drainWorker(fixture->tester);
    // Destroying the queue detaches the loop needed by the owner's close.
    if (fixture->env.worker.message_queue != NULL)
    {
        workerMessagesDestroy(&fixture->env.worker);
        mutexDestroy(&fixture->env.worker.control_mutex);
        twfRequireEqualU32(masterpoolGetCheckedOut(GSTATE.masterpool_messages), 0, "test retained a request message");
        masterpoolMakeEmpty(GSTATE.masterpool_messages);
        masterpoolDestroy(GSTATE.masterpool_messages);
        GSTATE.masterpool_messages = NULL;
    }
    if (! fixture->chain->contains_packet_node)
        twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tester);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

/**
 * Build one response payload of @p chunk_index and corrupt a single byte, which
 * is exactly what a misbehaving peer produces.
 */
static sbuf_t *makeCorruptResponse(testerclient_fixture_t *fixture, uint8_t chunk_index)
{
    sbuf_t *buf = testerclientCreatePayload(fixture->tester,
                                            fixture->line,
                                            chunk_index,
                                            0,
                                            testerclientGetChunkSize(fixture->tester, chunk_index),
                                            kTesterClientDirectionResponse);
    twfRequire(buf != NULL, "the payload generator must never return NULL");

    uint8_t *bytes = sbufGetMutablePtr(buf);
    bytes[sbufGetLength(buf) - 1U] ^= 0xFFU;
    return buf;
}

static void casePacketResponseDuringPause(bool stateless)
{
    twfSetCase(stateless ? "a stateless reply names an already submitted request"
                         : "a paused packet sender can verify replies to its submitted prefix");
    tosResetProcessApi(true);
    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, true);

    testerclient_tstate_t *ts = tunnelGetState(fixture.tester);
    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ts->packet_stateless      = stateless;
    ls->request_complete      = false;
    ls->packet_paused         = true;
    ls->request_tx_index      = stateless ? 2 : 1;
    const uint8_t accepted    = stateless ? 1 : 0;
    sbuf_t       *buf         = testerclientCreatePayload(fixture.tester,
                                            fixture.line,
                                            accepted,
                                            0,
                                            testerclientGetChunkSize(fixture.tester, accepted),
                                            kTesterClientDirectionResponse);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, buf);
    twfRequire(ls->response_rx_index == 1 && ! ls->response_complete && ls->packet_paused,
               "a valid response to a sent packet failed or cleared pressure");
    tosRequireNoProcessApiCall();

    const uint8_t future = ls->request_tx_index;
    buf                  = testerclientCreatePayload(fixture.tester,
                                    fixture.line,
                                    future,
                                    0,
                                    testerclientGetChunkSize(fixture.tester, future),
                                    kTesterClientDirectionResponse);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, buf);
    tosRequireAcceptedRequest(1);
    twfRequire(ls->terminal_failure && ls->response_rx_index == 1, "an unsent packet reply advanced verification");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
    tosResetProcessApi(true);
}

static void caseCorruptChecksumVerificationPreservesInput(void)
{
    const struct
    {
        testerclient_packet_ipv4_transport_e transport;
        uint8_t                              protocol;
        uint32_t                             checksum_offset;
    } cases[] = {{kTesterClientPacketIpv4TransportTcp, IP_PROTO_TCP, IP_HLEN + 16U},
                 {kTesterClientPacketIpv4TransportUdp, IP_PROTO_UDP, IP_HLEN + 6U},
                 {kTesterClientPacketIpv4TransportIcmp, IP_PROTO_ICMP, IP_HLEN + 2U}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        for (unsigned ip_checksum = 0; ip_checksum < 2; ++ip_checksum)
        {
            twfSetCase("testerclient rejected checksum verification preserves packet bytes");
            testerclient_fixture_t fixture;
            fixtureSetup(&fixture, true);
            testerclient_tstate_t *ts      = tunnelGetState(fixture.tester);
            ts->packet_ipv4_mode           = true;
            ts->packet_ipv4_transport      = cases[i].transport;
            ts->packet_ipv4_protocol       = cases[i].protocol;
            ts->packet_ipv4_ttl            = 64;
            ts->packet_ipv4_source_addr    = lwip_htonl(0xc0000201U);
            ts->packet_ipv4_dest_addr      = lwip_htonl(0xc0000202U);
            sbuf_t        *response        = testerclientCreatePayload(fixture.tester,
                                                         fixture.line,
                                                         1,
                                                         0,
                                                         testerclientGetChunkSize(fixture.tester, 1),
                                                         kTesterClientDirectionResponse);
            const uint32_t checksum_offset = ip_checksum ? 10U : cases[i].checksum_offset;
            sbufGetMutablePtr(response)[checksum_offset] ^= 0x80U;
            uint8_t original[64];
            twfRequire(sbufGetLength(response) <= sizeof(original), "checksum fixture exceeds snapshot capacity");
            memoryCopy(original, sbufGetRawPtr(response), sbufGetLength(response));
            twfRequire(! testerclientVerifyChunk(
                           fixture.tester, fixture.line, response, 1, kTesterClientDirectionResponse, NULL, NULL, NULL),
                       "client verification accepted corrupt checksum");
            twfRequire(memoryEqual(original, sbufGetRawPtr(response), sbufGetLength(response)),
                       "client rejected checksum verification modified its input");
            lineReuseBuffer(fixture.line, response);
            fixtureTeardown(&fixture);
            twfRequireNoLeakedBuffers();
        }
    }
}

// ---------------------------------------------------------------------------
// Category B: a packet-mode response mismatch
// ---------------------------------------------------------------------------

static void casePacketResponseMismatch(void)
{
    twfSetCase("testerclient packet response mismatch");
    tosResetProcessApi(true);

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, true);

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *response        = makeCorruptResponse(&fixture, 0);

    tunnelPrevDownstreamPayload(fixture.next, fixture.line, response);

    tosRequireAcceptedRequest(1);
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the response buffer must be recycled exactly once");
    twfRequireNoLeakedBuffers();

    // Nothing may happen after the verdict.
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a failed verdict must not forward a payload");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a failed verdict must not finish the line");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "a failed verdict must not answer downstream");

    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    twfRequireEqualU32(ls->response_rx_index, 0, "a failed verdict must not advance the response index");
    twfRequire(! ls->response_complete, "a failed verdict must not mark the response complete");

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: a stream-mode response mismatch
// ---------------------------------------------------------------------------

static void caseStreamResponseMismatch(void)
{
    twfSetCase("testerclient stream response mismatch");
    tosResetProcessApi(true);

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *response        = makeCorruptResponse(&fixture, 0);

    tunnelPrevDownstreamPayload(fixture.next, fixture.line, response);

    tosRequireAcceptedRequest(1);
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the rejected input must be recycled exactly once");
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a failed verdict must not forward a payload");

    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    twfRequireEqualU32(ls->response_rx_index, 0, "a failed verdict must not advance the response index");
    twfRequire(! ls->response_complete, "a failed verdict must not mark the response complete");

    fixtureTeardown(&fixture);
}

static void casePartialResponseMismatch(void)
{
    twfSetCase("TesterClient checks the next byte before receiving the entire chunk");
    tosResetProcessApi(true);
    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);
    testerclient_tstate_t *ts = tunnelGetState(fixture.tester);
    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ts->chunk_count           = kTesterClientChunkCount;
    const uint8_t last        = ts->chunk_count - 1;
    ls->response_rx_index     = last;
    const uint32_t first      = 65533;
    sbuf_t        *prefix =
        testerclientCreatePayload(fixture.tester, fixture.line, last, 0, first, kTesterClientDirectionResponse);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, prefix);
    twfRequire(lineIsAlive(fixture.line) && ls->response_rx_index == last && ls->response_rx_offset == first,
               "partial chunk did not preserve its byte offset");
    tosRequireNoProcessApiCall();
    twfRequireNoLeakedBuffers();

    sbuf_t *piece =
        testerclientCreatePayload(fixture.tester, fixture.line, last, first, 3, kTesterClientDirectionResponse);
    sbufGetMutablePtr(piece)[2] ^= 0x80;
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, piece);
    tosRequireAcceptedRequest(1);
    twfRequire(! lineIsAlive(fixture.line), "partial mismatch waited for the rest of the 2 MiB chunk");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: the worker-0 handoff is refused
// ---------------------------------------------------------------------------

static void refusedHandoffBody(void *argument)
{
    discard argument;

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, true);

    sbuf_t *response = makeCorruptResponse(&fixture, 0);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, response);
}

static void caseRefusedHandoffAborts(void)
{
    twfSetCase("testerclient verdict with a refused worker-0 handoff");

    // Inherited by the child: requestProgramShutdown() reports that no worker-0
    // handoff is available, which is the only path to the hard fallback.
    tosResetProcessApi(false);
    tosRequireChildExit("the refused-handoff verdict", refusedHandoffBody, NULL, kTosChildFallbackAbort);

    tosResetProcessApi(true);
}

static void caseSynchronousStartRefusalPropagatesStartupStatus(void)
{
    twfSetCase("testerclient synchronous worker-start refusal");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);
    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the TesterClient startup fixture");
    tunnel_chain_t chain = {.workers_count = 1};
    tester->chain        = &chain;

    ww_startup_context_t startup = {0};
    workerMessagesCloseAdmission(getWorker(0));
    wwStartupContextBegin(&startup);
    testerclientTunnelOnStart(tester);
    twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)),
               "TesterClient worker-start refusal reported startup success");
    tosRequireNoProcessApiCall();
    tunnelDestroy(tester);
    tosWorkerEnvTeardown(&env);
}

static void caseAcceptedQueuedTimerAdmissionClosureUsesCleanup(void)
{
    twfSetCase("testerclient accepted queued timer admission closure uses cleanup");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);
    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the TesterClient queued-start fixture");
    tunnel_chain_t chain = {.workers_count = 2};
    tester->chain        = &chain;

    const wid_t          previous_wid = tosSetCurrentWorker(1);
    ww_startup_context_t startup      = {0};
    wwStartupContextBegin(&startup);
    testerclientTunnelOnStart(tester);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "accepted queued setup reported startup failure");
    tosRequireNoProcessApiCall();

    workerMessagesCloseAdmission(getWorker(0));
    tosPumpWorker(&env, 0);
    tosRequireNoProcessApiCall();

    discard tosSetCurrentWorker(previous_wid);
    tunnelDestroy(tester);
    tosWorkerEnvTeardown(&env);
}

static void runPacketStartScheduleRefusal(uint32_t start_delay_ms)
{
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    twf_trace_t trace  = {0};
    tunnel_t   *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the packet-start TesterClient fixture");
    tunnel_t *next = twfCreateNextTunnel(&trace);
    tunnelBind(tester, next);

    tunnel_chain_t *chain        = twfChainCreate((tunnel_t *[]) {tester, next}, 2, true);
    line_t        **packet_lines = chain->packet_lines;
    tester->fnPacketResumeD      = testerclientTunnelDownstreamResume;

    testerclient_tstate_t *ts    = tunnelGetState(tester);
    ts->chunk_count              = kTestChunkCount;
    ts->packet_mode              = true;
    ts->packet_start_immediately = true;
    ts->packet_start_delay_ms    = start_delay_ms;
    ts->split_payload_burst      = kTesterClientSplitPayloadBurst;

    const wid_t previous_wid               = tosSetCurrentWorker(0);
    fail_next_line_task                    = start_delay_ms == 0;
    fail_next_delayed_line_task            = start_delay_ms > 0;
    forbid_delayed_line_task               = start_delay_ms == 0;
    forbid_delayed_line_task_after_refusal = start_delay_ms > 0;
    delayed_line_task_submissions          = 0;
    tester->fnInitU                        = testerclientStartLine;
    twfRequirePacketHold(packet_lines[0]);
    tunnelUpstreamInit(tester, packet_lines[0]);

    tosRequireAcceptedRequest(1);
    twfRequireEqualU32(delayed_line_task_submissions,
                       start_delay_ms > 0 ? 1U : 0U,
                       "request admission failure still submitted a line watchdog");
    twfRequirePacketHold(packet_lines[0]);
    testerclient_lstate_t *ls = lineGetState(packet_lines[0], tester);
    twfRequire(! ls->request_send_scheduled, "rejected packet request remained marked as scheduled");
    tunnelPacketPrevDownstreamResume(next, packet_lines[0]);
    testerclientWatchdogTask(tester, packet_lines[0]);
    tosRequireAcceptedRequest(1);
    twfRequire(! ls->request_send_scheduled && ls->terminal_failure, "a late Resume revived failed packet progress");

    forbid_delayed_line_task               = false;
    forbid_delayed_line_task_after_refusal = false;
    drainWorker(tester);
    twfRequirePacketHold(packet_lines[0]);
    twfRequireLineStateZeroed(packet_lines[0], tester, "worker Stop left rejected packet-start state alive");
    discard tosSetCurrentWorker(previous_wid);

    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(tester);
    tosWorkerEnvTeardown(&env);
}

static void casePacketStartRefusalDoesNotArmWatchdog(void)
{
    twfSetCase("testerclient packet request refusal does not arm watchdog");
    runPacketStartScheduleRefusal(0);
}

static void caseDelayedPacketStartRefusalDoesNotArmWatchdog(void)
{
    twfSetCase("testerclient delayed packet request refusal does not arm watchdog");
    runPacketStartScheduleRefusal(1);
}

static void establishAndResumeDuringPacketInit(tunnel_t *t, line_t *l)
{
    // The request and watchdog timers acquire their references only after Init returns.
    twfRequireEqualU32(twfLineRefCount(l), 1, "packet head retained the line during Init");
    const testerclient_tstate_t *ts = tunnelGetState(t->prev);
    const testerclient_lstate_t *ls = lineGetState(l, t->prev);
    twfRequire(ts->workers[lineGetWID(l)].line == l, "packet head published Init before its worker slot");
    twfRequire(ls->packet_paused == (lineGetWID(l) == 0), "packet head lost the Pause from its paired branch");
    twfNextInit(t, l);
    tunnelPrevDownstreamEst(t, l);
    tunnelPacketPrevDownstreamResume(t, l);
}

static void caseSynchronousEstPreservesPacketStartDelay(void)
{
    twfSetCase("manager starts each TesterClient packet head once and synchronous Est preserves the send delay");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    enum
    {
        kWorkers = 2
    };
    tosWorkerEnvSetup(&env, kWorkers, kTestLargeBufferSize, kTestSmallBufferSize);

    node_t node             = nodeTesterClientGet();
    node.node_settings_json = cJSON_Parse("{\"packet-mode\":true,\"packet-start-immediately\":true,"
                                          "\"packet-start-delay-ms\":60000}");
    twfRequire(node.node_settings_json != NULL, "failed to parse packet-start settings");
    twf_trace_t trace  = {0};
    tunnel_t   *tester = node.createHandle(&node);
    tunnel_t   *next   = twfCreateNextTunnel(&trace);
    twfRequire(tester != NULL, "failed to create delayed packet-start fixture");
    next->fnInitU = establishAndResumeDuringPacketInit;
    tunnelBind(tester, next);

    tunnel_chain_t *chain         = twfChainCreateForWorkers((tunnel_t *[]) {tester, next}, 2, true, kWorkers);
    line_t        **packet_lines  = chain->packet_lines;
    request_line_task_submissions = delayed_line_task_submissions = delayed_request_submissions = 0;
    last_request_delay_ms                                                                       = 0;

    // The manager admits each worker's Init before invoking the node's onStart.
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    twfRequire(packettunnelQueueInit(tester, NULL), "could not queue the manager's packet-head Init");
    tester->onStart(tester);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "packet head startup failed");
    twfRequireEqualU32(trace.next_init, 0, "packet head ran Init before worker dispatch");
    for (wid_t wid = 0; wid < kWorkers; ++wid)
        twfRequirePacketHold(packet_lines[wid]);
    // Another head in a Bridge pair can initialize the same line from downstream first.
    tunnelDownstreamInit(tester, packet_lines[0]);
    twfRequirePacketHold(packet_lines[0]);
    tunnelPacketDownstreamPause(tester, packet_lines[0]);
    for (wid_t wid = 0; wid < kWorkers; ++wid)
    {
        tosPumpWorker(&env, wid);
        twfRequirePacketHold(packet_lines[wid]);
        twfRequireEqualU32(trace.next_init, wid + 1U, "expected exactly one packet-side Init per worker");
        twfRequireEqualU32(twfComponentTimers(env.loops[wid]), 2, "expected only the delayed request and its watchdog");
    }
    tosRequireNoProcessApiCall();
    twfRequireEqualU32(request_line_task_submissions, 0, "synchronous Est bypassed packet start delay");
    twfRequireEqualU32(delayed_request_submissions, kWorkers, "expected one delayed request per worker");
    twfRequireEqualU32(last_request_delay_ms, 60000, "packet start changed the configured delay");
    twfRequireEqualU32(trace.next_payload, 0, "packet payload escaped before the configured delay");

    for (wid_t wid = 0; wid < kWorkers; ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(getWorker(wid));
        twfDrainWorkerDispatch(getWorker(wid));
        twfRequireEqualU32(twfLineRefCount(packet_lines[wid]), 1, "canceled packet start retained line references");
        tester->onWorkerStop(tester, wid);
        twfRequirePacketHold(packet_lines[wid]);
        twfRequireLineStateZeroed(packet_lines[wid], tester, "worker Stop left delayed packet-start state alive");
    }
    tester->onDestroy(tester, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    tunnelDestroy(next);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    tosWorkerEnvTeardown(&env);
}

typedef enum testerclient_start_case_e
{
    kOwnedStartWithoutEst,
    kOwnedStartPaused,
    kOwnedStartFinish,
    kOwnedStartRefused,
    kOwnedStartRequestStop
} testerclient_start_case_e;

static void pauseDuringOwnedInit(tunnel_t *t, line_t *l)
{
    twfNextInit(t, l);
    tunnelPrevDownstreamEst(t, l);
    tunnelReleaseInput(t, l, true);
    twfRequireEqualU32(request_line_task_submissions, 0, "Est or a release scheduled a request during Init");
    tunnelHoldPressure(t, l, true);
}

static void finishDuringOwnedInit(tunnel_t *t, line_t *l)
{
    twfNextInit(t, l);
    tunnelCloseFrom(t, l);
}

static void requestStopDuringOwnedInit(tunnel_t *t, line_t *l)
{
    twfNextInit(t, l);
    discard wloopRequestQuiesce(getWorkerLoop(lineGetWID(l)));
}

static void startInCallback(void *userdata)
{
    tunnel_t              *tester = userdata;
    testerclient_tstate_t *ts     = tunnelGetState(tester);
    testerclientStartWorkerTestInvoke(getWorker(0), tester);
    line_t *line = ts->workers[0].line;
    twfRequire(line != NULL && lineRunnableEventCount(line) != 0, "queued replies interrupted startup");
    twfRequire(request_line_task_submissions == 0 &&
                   delayed_line_task_submissions == (unsigned) tunnelConsumerPaused(tester, line, true),
               "startup scheduled a sender or armed the watchdog for a closed output");
}

static void runOwnedStartup(testerclient_start_case_e start_case, bool in_callback)
{
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    twf_trace_t trace  = {0};
    tunnel_t   *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the normal-line startup fixture");
    tunnel_t *next    = twfCreateNextTunnel(&trace);
    tester->fnEstD    = testerclientTunnelDownstreamEst;
    tester->onLineCleanup = testerclientCleanup;
    tester->onProtocolProgress = testerclientBurstSettled;
    tester->fnFinishD = testerclientTunnelDownstreamFinish;
    tester->onRetryUpstream = testerclientOnProduce;
    tunnelBind(tester, next);

    tunnel_chain_t        *chain = twfChainCreate((tunnel_t *[]) {tester, next}, 2, false);
    testerclient_tstate_t *ts = tunnelGetState(tester);
    ts->chunk_count           = 1;
    ts->split_payload_burst   = 1;
    if (start_case == kOwnedStartPaused)
    {
        next->fnInitU = pauseDuringOwnedInit;
    }
    else if (start_case == kOwnedStartFinish)
    {
        next->fnInitU = finishDuringOwnedInit;
    }
    else if (start_case == kOwnedStartRequestStop)
    {
        next->fnInitU = requestStopDuringOwnedInit;
    }

    request_line_task_submissions = delayed_line_task_submissions = 0;
    fail_next_line_task                                           = start_case == kOwnedStartRefused;
    if (in_callback)
        wloopInvokeNormalCallback(env.loops[0], startInCallback, tester);
    else
        testerclientStartWorkerTestInvoke(getWorker(0), tester);
    twfRequireEqualU32(trace.next_init, 1, "startup did not initialize the next node");

    if (start_case == kOwnedStartFinish || start_case == kOwnedStartRefused)
    {
        tosRequireAcceptedRequest(1);
        twfRequire(ts->workers[0].line == NULL, "startup failure left the owned line attached");
        twfRequireEqualU32(trace.next_finish,
                           start_case == kOwnedStartRefused ? 1 : 0,
                           "startup failure sent Finish in the wrong direction");
        twfRequireEqualU32(request_line_task_submissions,
                           start_case == kOwnedStartRefused ? 1 : 0,
                           "startup failure submitted an unexpected request task");
        twfRequireEqualU32(delayed_line_task_submissions, 0, "startup failure armed the watchdog");
    }
    else
    {
        line_t *line = ts->workers[0].line;
        twfRequire(line != NULL && lineIsAlive(line), "successful Init did not leave an owned line");
        if (start_case == kOwnedStartRequestStop)
        {
            twfRequireEqualU32(request_line_task_submissions, 1, "stop request interrupted admitted startup");
            twfRequireEqualU32(delayed_line_task_submissions, 1, "stop request prevented watchdog publication");
            twfRequire(! wloopIsQuiescing(env.loops[0]), "startup applied a request before the loop checkpoint");
            tosPumpWorker(&env, 0);
            twfRequire(wloopIsQuiescing(env.loops[0]), "the next checkpoint did not enter quiescence");
            twfRequireEqualU32(trace.next_payload, 0, "the next turn ran a request after observing stop");
        }
        else
        {
            twfRequireEqualU32(delayed_line_task_submissions, 1, "successful Init did not arm one watchdog");
            if (start_case == kOwnedStartPaused)
            {
                twfRequireEqualU32(request_line_task_submissions, 0, "paused Init scheduled a request");
                tosPumpWorker(&env, 0);
                twfRequireEqualU32(trace.next_payload, 0, "paused Init emitted a request");
                tunnelReleaseInput(next, line, true);
            }

            tosPumpWorker(&env, 0);
            twfRequireEqualU32(request_line_task_submissions, 1, "startup did not schedule exactly one request");
            twfRequireEqualU32(trace.next_payload, 1, "startup did not send exactly one request");
        }
        tosRequireNoProcessApiCall();
        drainWorker(tester);
        twfRequire(! ts->workers[0].line && ! trace.next_finish, "worker drain retained a stream or emitted Finish");
        tosRequireNoProcessApiCall();
    }
    twfChainDestroy(chain);
    tunnelDestroy(next);
    tunnelDestroy(tester);
    tosWorkerEnvTeardown(&env);
}

static void caseOwnedStartup(void)
{
    twfSetCase("testerclient normal startup sends without Est");
    runOwnedStartup(kOwnedStartWithoutEst, false);
    twfSetCase("testerclient normal startup honors pressure during Init");
    runOwnedStartup(kOwnedStartPaused, false);
    runOwnedStartup(kOwnedStartPaused, true);
    twfSetCase("testerclient Finish during Init suppresses startup");
    runOwnedStartup(kOwnedStartFinish, false);
    runOwnedStartup(kOwnedStartFinish, true);
    twfSetCase("testerclient request refusal closes its owned line without arming a watchdog");
    runOwnedStartup(kOwnedStartRefused, false);
    twfSetCase("testerclient stop request during Init lets startup settle before the checkpoint");
    runOwnedStartup(kOwnedStartRequestStop, false);
}

typedef enum early_response_end_e
{
    kEarlyTimeout,
    kEarlyResume,
    kEarlyPeerFinish,
    kEarlyDeliveryTimeout,
    kEarlyDeliveryRelease
} early_response_end_t;

static void caseEarlyResponseDuringPause(early_response_end_t outcome)
{
    twfSetCase("testerclient early verification preserves the original deadline for an unsent request");
    twf_payload_gate_t gate = {0};
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);
    twf_trace_t trace  = {0};
    tunnel_t   *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "could not create early response client");
    tunnel_t *relay = tunnelCreate(NULL, 0, 0);
    twfRequire(relay != NULL, "could not create request relay");
    tunnel_t *next     = twfCreateNextTunnel(&trace);
    next->fnInitU      = pauseDuringOwnedInit;
    tester->fnEstD     = testerclientTunnelDownstreamEst;
    tester->onRetryUpstream = testerclientOnProduce;
    tester->fnPayloadD = testerclientTunnelDownstreamPayload;
    tester->onLineCleanup = testerclientCleanup;
    tester->onProtocolProgress = testerclientBurstSettled;
    tester->fnFinishD     = testerclientTunnelDownstreamFinish;
    tunnelBind(tester, relay);
    tunnelBind(relay, next);
    tunnel_chain_t        *chain  = twfChainCreate((tunnel_t *[]) {tester, relay, next}, 3, false);
    testerclient_tstate_t *ts     = tunnelGetState(tester);
    ts->chunk_count               = 1;
    ts->allow_early_response      = true;
    request_line_task_submissions = delayed_line_task_submissions = 0;
    line_t *line                                                  = twfObservedLine(tester);
    testerclientStartLine(tester, line);
    twfRequireEqualU32(twfComponentTimers(env.loops[0]), 1, "paused stream did not arm its watchdog");
    const uint64_t deadline = TIMER_ENTRY(env.loops[0]->timers.root)->next_timeout;
    sbuf_t        *reply    = testerclientCreatePayload(tester, line, 0, 0, 1, kTesterClientDirectionResponse);
    tunnelPrevDownstreamPayload(next, line, reply);
    twfRequire(ts->workers[0].completed && trace.next_payload == 0, "valid early response was not verified");
    tosRequireNoProcessApiCall();
    if (outcome == kEarlyTimeout)
    {
        TIMER_ENTRY(env.loops[0]->timers.root)->next_timeout = 0;
    }
    else
    {
        tosPumpWorker(&env, 0);
        tosRequireNoProcessApiCall();
        twfRequire(lineIsAlive(line), "the completion sweep closed a paused request");
        testerclient_lstate_t *ls = lineGetState(line, tester);
        twfRequire(ls->close_after_request && twfComponentTimers(env.loops[0]) == 1 &&
                       TIMER_ENTRY(env.loops[0]->timers.root)->next_timeout == deadline,
                   "waiting for the last write armed a polling timer or changed the deadline");
        if (outcome == kEarlyResume)
            tunnelReleaseInput(next, line, true);
        else if (outcome == kEarlyPeerFinish)
            tunnelCloseFrom(next, line);
        else
        {
            // The final byte retires the generator but still needs delivery
            // before the verified early response can count as a success.
            twfParkPayload(&gate, next, line, true);
            tunnelRequireControlInput(relay, line, true, true);
            tosPumpWorker(&env, 0);
            tosRequireNoProcessApiCall();
            twfRequire(ls->request_complete && ls->response_complete && ls->close_after_request &&
                           tunnelNotifyPending(tester, line, true, kNotifyDelivery) &&
                           lineQueuedPayloadCount(line, true) == 1 && ! trace.next_payload &&
                           twfComponentTimers(env.loops[0]) == 1 &&
                           TIMER_ENTRY(env.loops[0]->timers.root)->next_timeout == deadline,
                       "the last byte did not retain the original watchdog through delivery");
            if (outcome == kEarlyDeliveryTimeout)
            {
                TIMER_ENTRY(env.loops[0]->timers.root)->next_timeout = 0;
                tosPumpWorker(&env, 0);
                tosRequireAcceptedRequest(1);
                twfRequire(! ts->workers[0].line && ! atomicLoadRelaxed(&ts->closed_workers) && ! trace.next_finish,
                           "timeout credited the verified worker or passed its queued request");
            }
            twfReleasePayload(&gate);
        }
    }
    tosPumpWorker(&env, 0);
    tosRequireAcceptedRequest(outcome == kEarlyTimeout || outcome == kEarlyDeliveryTimeout ? 1 : 0);
    twfRequireEqualU32(
        trace.next_payload, outcome != kEarlyTimeout && outcome != kEarlyPeerFinish, "unexpected final request count");
    twfRequireEqualU32(trace.next_finish, outcome != kEarlyPeerFinish, "premature or reflected Finish");
    twfRequire(! lineIsAlive(line) && ts->workers[0].line == NULL, "completed or timed-out stream stayed live");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "waiting for the request scheduled a polling timer");
    workerMessagesCleanupPending(&env.workers[0]);
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(relay);
    tunnelDestroy(next);
    tunnelDestroy(tester);
    tosWorkerEnvTeardown(&env);
}

static input_result_t estAndResumeDuringRequestPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, l, buf);
    tunnelPrevDownstreamEst(t, l);
    tunnelHoldPressure(t, l, true);
    tunnelReleaseInput(t, l, true);
    return kInputReady;
}

static void openRequestQueue(testerclient_fixture_t *fixture)
{
    GSTATE.masterpool_messages = masterpoolCreateWithCapacity(16);
    workerMessagesInstallMasterPoolCallbacks(GSTATE.masterpool_messages);
    mutexInit(&fixture->env.worker.control_mutex);
    workerMessagesInit(&fixture->env.worker);
    twfRequire(workerMessagesOpenAdmission(&fixture->env.worker), "request fixture admission did not open");
}

static void closeRequestQueue(testerclient_fixture_t *fixture)
{
    workerMessagesCloseAdmission(&fixture->env.worker);
    workerMessagesCleanupPending(&fixture->env.worker);
}

static input_result_t pauseFirstPacket(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(t, l, buf);
    t->fnPayloadU = twfNextPayload;
    tunnelPacketPrevDownstreamPause(t, l);
    return kInputReady;
}

static void caseDefaultStreamRequestTurns(bool blocked, bool abort_line)
{
    twfSetCase("TesterClient yields between ordinary request buffers even without pressure");
    tosResetProcessApi(true);
    testerclient_fixture_t f;
    tunnel_t              *relay = tunnelCreate(NULL, 0, 0);
    twfRequire(relay != NULL, "could not create request relay");
    fixtureSetupPath(&f, false, relay);
    openRequestQueue(&f);
    f.env.loop->status        = WLOOP_STATUS_RUNNING;
    testerclient_lstate_t *ls = lineGetState(f.line, f.tester);
    ls->request_complete      = false;
    ls->request_ready         = true;
    twf_payload_gate_t gate   = {0};
    if (blocked)
    {
        // A protocol waiting for control traffic keeps its producer
        // running while ordinary output queues at the next receiver.
        tunnelRequireControlInput(relay, f.line, true, true);
        twfParkPayload(&gate, f.next, f.line, true);
    }
    twfRequire(testerclientScheduleRequestSend(f.tester, f.line, ls), "request scheduling failed");
    for (unsigned i = 1; i <= kTestChunkCount; ++i)
    {
        discard wloopProcessEvents(f.env.loop, 0);
        if (blocked)
            twfRequire(! f.trace.next_payload && ls->request_tx_index == i && lineQueuedPayloadCount(f.line, true) == i,
                       "request did not reserve one queued buffer per turn");
        else
            twfRequireEqualU32(f.trace.next_payload, i, "expected one request buffer per turn");
    }
    if (blocked)
    {
        twfRequire(ls->request_complete && ls->request_send_scheduled &&
                       tunnelNotifyPending(f.tester, f.line, true, kNotifyDelivery),
                   "the final request did not retain the sender through delivery");
        if (abort_line)
        {
            tunnelFailLine(f.next, f.line);
            tosRequireAcceptedRequest(1);
            twfRequire(! lineIsAlive(f.line) && ! f.trace.next_finish, "Abort left the line alive or emitted Finish");
            twfRequireLineStateZeroed(f.line, f.tester, "Abort retained TesterClient sender state");
            testerclient_tstate_t *ts = tunnelGetState(f.tester);
            twfRequire(ts->workers[0].line == NULL && atomicLoadRelaxed(&ts->closed_workers) == 0,
                       "Abort counted a verified worker or retained its inventory");
            closeRequestQueue(&f);
            fixtureTeardown(&f);
            tunnelDestroy(relay);
            return;
        }
        twfReleasePayload(&gate);
        twfRequireEqualU32(f.trace.next_payload, kTestChunkCount, "unblocking lost or duplicated a request buffer");
    }
    twfRequire(ls->request_complete && ! ls->request_send_scheduled, "request sender did not settle");
    tosRequireNoProcessApiCall();
    closeRequestQueue(&f);
    fixtureTeardown(&f);
    tunnelDestroy(relay);
}

static void caseZeroDelayRequestBursts(void)
{
    twfSetCase("TesterClient queues a full second burst at zero delay");
    tosResetProcessApi(true);
    testerclient_fixture_t f;
    fixtureSetup(&f, false);
    openRequestQueue(&f);
    testerclient_tstate_t *ts  = tunnelGetState(f.tester);
    ts->max_payload_size       = 2;
    ts->split_payload_burst    = 2;
    ts->split_payload_delay_ms = 0;
    testerclient_lstate_t *ls  = lineGetState(f.line, f.tester);
    ls->request_complete       = false;
    ls->request_ready          = true;
    twfRequire(testerclientScheduleRequestSend(f.tester, f.line, ls), "request scheduling failed");

    // Chunks of 1, 2 and 4 bytes produce two bursts of two buffers each.
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.trace.next_payload == 2 && f.trace.next_payload_bytes == 3 && ! twfComponentTimers(f.env.loop),
               "first request burst did not yield without a timer");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.trace.next_payload == 4 && f.trace.next_payload_bytes == 7 && ls->request_complete &&
                   ! ls->request_send_scheduled,
               "second request burst did not finish in one turn");
    tosRequireNoProcessApiCall();
    closeRequestQueue(&f);
    fixtureTeardown(&f);
}

static void caseQueuedPacketPause(bool paced)
{
    twfSetCase(paced ? "packet Resume finishes the interrupted burst before applying the delay"
                     : "testerclient waits for a queued packet Pause before replacing the sender");
    tosResetProcessApi(true);
    testerclient_fixture_t f;
    fixtureSetup(&f, true);
    openRequestQueue(&f);
    f.env.loop->status            = WLOOP_STATUS_RUNNING;
    f.tester->fnEstD              = testerclientTunnelDownstreamEst;
    f.tester->fnPacketPauseD      = testerclientTunnelDownstreamPause;
    f.tester->fnPacketResumeD     = testerclientTunnelDownstreamResume;
    f.next->fnPayloadU            = pauseFirstPacket;
    testerclient_tstate_t *ts     = tunnelGetState(f.tester);
    if (paced)
    {
        ts->chunk_count            = 3;
        ts->split_payload_burst    = 2;
        ts->split_payload_delay_ms = 60000;
    }
    testerclient_lstate_t *ls     = lineGetState(f.line, f.tester);
    ls->request_tx_index          = 0;
    ls->request_complete          = false;
    request_line_task_submissions = delayed_request_submissions = 0;
    tunnelPrevDownstreamEst(f.next, f.line);
    tunnelPrevDownstreamEst(f.next, f.line);
    twfRequireEqualU32(request_line_task_submissions, 1, "repeated packet Est must schedule one request sender");
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(ls->packet_paused && ! ls->request_send_scheduled && f.trace.next_payload == 1 &&
                   request_line_task_submissions == 1,
               "queued Pause admitted a redundant sender or another packet");
    tunnelPacketPrevDownstreamResume(f.next, f.line);
    discard wloopProcessEvents(f.env.loop, 0);
    if (paced)
    {
        tunnelPacketPrevDownstreamResume(f.next, f.line);
        twfRequire(f.trace.next_payload == 2 && ls->request_send_scheduled && delayed_request_submissions == 1 &&
                       last_request_delay_ms == ts->split_payload_delay_ms && twfComponentTimers(f.env.loop) == 1,
                   "packet Resume bypassed the delay or restarted the burst");
        TIMER_ENTRY(f.env.loop->timers.root)->next_timeout = 0;
        discard wloopProcessEvents(f.env.loop, 0);
    }
    twfRequire(ls->request_complete && ! ls->request_send_scheduled && f.trace.next_payload == ts->chunk_count &&
                   request_line_task_submissions == 2 && ! twfComponentTimers(f.env.loop),
               "packet Resume lost or duplicated pending requests");
    tosRequireNoProcessApiCall();
    closeRequestQueue(&f);
    fixtureTeardown(&f);
}

static void caseRepeatedEstPreservesSplitRequestDelay(void)
{
    twfSetCase("testerclient Est and a release during delivery preserve split request delay");
    tosResetProcessApi(true);
    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);
    openRequestQueue(&fixture);
    fixture.env.loop->status  = WLOOP_STATUS_RUNNING;
    fixture.tester->fnEstD    = testerclientTunnelDownstreamEst;
    fixture.next->fnPayloadU  = estAndResumeDuringRequestPayload;

    testerclient_tstate_t *ts     = tunnelGetState(fixture.tester);
    ts->max_payload_size          = 1;
    ts->split_payload_delay_ms    = 60000;
    ts->split_payload_burst       = 1;
    testerclient_lstate_t *ls     = lineGetState(fixture.line, fixture.tester);
    ls->request_complete          = false;
    ls->request_ready             = true;
    request_line_task_submissions = delayed_line_task_submissions = 0;

    twfRequire(testerclientScheduleRequestSend(fixture.tester, fixture.line, ls), "first request admission failed");
    for (unsigned i = 0; i < 8; ++i)
        discard wloopProcessEvents(fixture.env.loop, 0);
    twfRequireEqualU32(request_line_task_submissions, 1, "reentrant notification scheduled immediate split progress");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "reentrant notification bypassed the split request delay");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "reentrant notification created extra delayed request tasks");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loop), 1, "split request did not retain exactly one timer");
    tunnelDownstreamEst(fixture.tester, fixture.line);
    twfRequireEqualU32(request_line_task_submissions, 1, "repeated Est replaced delayed progress with immediate work");
    twfRequireEqualU32(twfLineRefCount(fixture.line), 3, "repeated Est retained extra request roots");
    tosRequireNoProcessApiCall();

    closeRequestQueue(&fixture);
    twfRequireEqualU32(twfLineRefCount(fixture.line), 2, "canceled split request retained the owned line");
    fixtureTeardown(&fixture);
}

static void caseDelayedSplitRequestRefusalClosesLine(void)
{
    twfSetCase("testerclient delayed split request refusal closes the line");
    tosResetProcessApi(true);

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);

    testerclient_tstate_t *ts  = tunnelGetState(fixture.tester);
    ts->max_payload_size       = 1;
    ts->split_payload_delay_ms = 1;
    ts->split_payload_burst    = 1;

    testerclient_lstate_t *ls  = lineGetState(fixture.line, fixture.tester);
    ls->request_ready          = true;
    ls->request_complete       = false;
    ls->request_send_scheduled = true;

    fail_next_delayed_line_task            = true;
    forbid_delayed_line_task_after_refusal = true;
    forbid_delayed_line_task               = false;
    delayed_line_task_submissions          = 0;
    testerclientRequestSendTask(fixture.tester, fixture.line);

    tosRequireAcceptedRequest(1);
    twfRequire(! lineIsAlive(fixture.line), "split-progress refusal left the owned normal line alive");
    twfRequire(ts->workers[0].line == NULL, "split-progress refusal left the owned line published");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "split-progress fixture did not send one partial payload");
    twfRequireEqualU32(fixture.trace.next_finish, 1, "split-progress refusal did not finish away from the owner");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "split-progress refusal armed later work");
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "split-progress refusal left its latch or state alive");

    forbid_delayed_line_task               = false;
    forbid_delayed_line_task_after_refusal = false;
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: a terminal verdict inside the owner's own Finish handler
// ---------------------------------------------------------------------------
//
static void caseTerminalDownstreamFinishClosesOwnedLine(void)
{
    twfSetCase("testerclient terminal downstream Finish closes its owned line");
    tosResetProcessApi(true);

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);

    testerclient_tstate_t *ts = tunnelGetState(fixture.tester);
    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);

    // The peer closed before the response was fully verified: a real verdict.
    ls->response_complete = false;

    tunnelCloseFrom(fixture.next, fixture.line);
    tosRequireAcceptedRequest(1);

    twfRequire(ts->workers[0].line == NULL, "the terminal failure must detach the worker slot");
    twfRequire(! lineIsAlive(fixture.line), "the terminal failure must close the worker line");

    // next finished us, so nothing may go back that way.
    twfRequireEqualU32(fixture.trace.next_finish, 0, "a received downstream Finish must not be reflected upstream");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "a failed verdict must not forward a payload");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "a failed verdict must not answer downstream");
    twfRequireNoLeakedBuffers();

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category A: a completed worker is finished before the final-worker sweep
// ---------------------------------------------------------------------------
//
// Kcp waits for every worker to verify its response before it closes the
// completed streams. A peer Finish can close an earlier worker in that gap. Its
// slot must be detached and counted before the final worker queues the sweep.

static void caseSuccessfulDownstreamFinishClosesBeforeSweep(void)
{
    enum
    {
        kWorkerCount = 2
    };

    twfSetCase("testerclient successful downstream Finish closes before Kcp sweep");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    twf_trace_t trace  = {0};
    tunnel_t   *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the multi-worker TesterClient tunnel");
    tunnel_t *next = twfCreateNextTunnel(&trace);
    tunnelBind(tester, next);

    node_t kcp_node = {.type = (char *) "KcpClient"};
    next->node      = &kcp_node;

    tester->onLineCleanup = testerclientCleanup;
    tester->onProtocolProgress = testerclientBurstSettled;
    tester->fnFinishD     = testerclientTunnelDownstreamFinish;
    tunnel_chain_t *chain = twfChainCreateForWorkers((tunnel_t *[]) {tester, next}, 2, false, kWorkerCount);
    line_t *lines[kWorkerCount];
    for (wid_t wi = 0; wi < kWorkerCount; ++wi)
    {
        const wid_t previous_wid = tosSetCurrentWorker(wi);
        lines[wi]                 = twfObservedLine(tester);
        testerclient_lstate_t *ls = lineGetState(lines[wi], tester);
        testerclientLinestateInitialize(ls);
        ls->request_complete  = true;
        ls->response_complete = true;
        tunnelNextUpstreamInit(tester, lines[wi]);
        discard tosSetCurrentWorker(previous_wid);
    }

    testerclient_tstate_t *ts = tunnelGetState(tester);
    ts->chunk_count           = kTestChunkCount;
    ts->workers[0].line       = lines[0];
    ts->workers[0].completed  = true;
    ts->workers[1].line       = lines[1];
    atomicStoreRelaxed(&ts->completed_workers, 1);

    // Worker 0 completed earlier, then its peer closed it before worker 1
    // completed. The received Finish must not be reflected toward that peer.
    wid_t previous_wid = tosSetCurrentWorker(0);
    tunnelCloseFrom(next, lines[0]);
    twfRequire(ts->workers[0].line == NULL, "successful Finish must detach the completed worker slot");
    twfRequire(! lineIsAlive(lines[0]), "successful Finish must close the completed worker line");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->closed_workers), 1, "successful Finish must count the closed worker");
    twfRequireEqualU32(trace.next_finish, 0, "a received downstream Finish must not be reflected upstream");
    tosRequireNoProcessApiCall();

    twfReleaseObservedLine(lines[0]);
    lines[0] = NULL;
    discard tosSetCurrentWorker(previous_wid);

    // Worker 1 is the last completion. It queues one worker-local sweep
    // dispatch per slot; worker 0 must skip its detached line, while worker 1
    // closes normally and supplies the second closed-worker count.
    previous_wid = tosSetCurrentWorker(1);
    testerclientMarkWorkerComplete(tester, lines[1]);
    discard tosSetCurrentWorker(previous_wid);

    // The sweep already runs on the line owner. A refused extra task must
    // never turn a verified response into a failure.
    fail_next_line_task = true;
    tosPumpWorker(&env, 0);
    tosPumpWorker(&env, 1);
    twfRequire(fail_next_line_task, "the completion sweep depended on a second task");
    fail_next_line_task = false;

    twfRequire(ts->workers[0].line == NULL, "the sweep must leave the externally closed slot detached");
    twfRequire(ts->workers[1].line == NULL, "the sweep must detach the internally closed slot");
    twfRequireEqualU32(
        (uint32_t) atomicLoadRelaxed(&ts->closed_workers), kWorkerCount, "every completed stream must be counted");
    twfRequireEqualU32(trace.next_finish, 1, "only the internally closed worker may send upstream Finish");
    tosRequireAcceptedRequest(0);
    twfRequireLineStateZeroed(lines[1], tester, "the final worker line state was not destroyed");

    previous_wid = tosSetCurrentWorker(1);
    twfRequire(! lineIsAlive(lines[1]), "the sweep must close the final worker line");
    twfReleaseObservedLine(lines[1]);
    lines[1] = NULL;
    discard tosSetCurrentWorker(previous_wid);

    twfChainDestroy(chain);
    tosWorkerEnvTeardown(&env);
    tunnelDestroy(next);
    tunnelDestroy(tester);
}

// ---------------------------------------------------------------------------
// Required-task terminal fallback: worker Stop owns any unscheduled line
// ---------------------------------------------------------------------------

static void caseWorkerStopClosesUnscheduledOwnedLine(void)
{
    twfSetCase("testerclient worker stop closes an unscheduled owned line");
    tosResetProcessApi(true);

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, false);

    testerclient_tstate_t *ts = tunnelGetState(fixture.tester);
    drainWorker(fixture.tester);

    twfRequire(ts->workers[0].line == NULL, "worker Stop must detach the owned line");
    twfRequire(fixture.line->aborting && ! fixture.trace.next_finish && ! atomicLoadRelaxed(&ts->closed_workers),
               "worker Stop delivered Finish or counted an unfinished stream as verified");
    tosRequireNoProcessApiCall();
    twfRequire(! lineIsAlive(fixture.line), "worker Stop returned with the owned line still alive");
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "worker Stop left TesterClient line state behind");
    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Packet-line state must be drained by the exact owning worker
// ---------------------------------------------------------------------------

static void armPacketRequestDelivery(void *userdata)
{
    tunnel_t *tester = userdata;
    line_t   *line   = tunnelchainGetWorkerPacketLine(tester->chain, getCurrentWorkerWID());
    twfRequire(tunnelNotifyDelivery(tester, line, true, false), "failed to arm request delivery");
}

static void casePacketWorkerStopSettlesOwnerState(void)
{
    enum
    {
        kWorkerCount = 2
    };

    twfSetCase("testerclient packet worker Stop settles worker-affine state");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the packet worker-stop TesterClient fixture");
    tester->onProtocolProgress = testerclientBurstSettled;

    tunnel_chain_t *chain        = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, kWorkerCount);
    line_t        **packet_lines = chain->packet_lines;

    testerclient_tstate_t *ts = tunnelGetState(tester);
    ts->packet_mode           = true;

    const uint32_t recycles_before = twfRecycleCount();
    for (wid_t wid = 0; wid < kWorkerCount; ++wid)
    {
        line_t *line = packet_lines[wid];

        const wid_t            previous_wid = tosSetCurrentWorker(wid);
        testerclient_lstate_t *ls           = lineGetState(line, tester);
        testerclientLinestateInitialize(ls);

        if (wid == 0)
        {
            // Terminal scalar progress remains after all work has settled.
            ls->request_tx_index               = 11;
            ls->response_rx_index              = 11;
            ls->packet_stateless_response_mask = UINT32_C(2047);
            ls->request_complete               = true;
            ls->response_complete              = true;
        }
        else
        {
            ls->request_send_scheduled = true;
            ls->packet_paused          = true;
            // A control callback returns without serving the ready notification.
            wloopInvokeControlCallback(env.loops[wid], armPacketRequestDelivery, tester);
            twfRequire(tunnelNotifyPending(tester, line, true, kNotifyDelivery), "expected pending request delivery");
        }
        twfBeginWorkerQuiesce(&env.workers[wid]);
        twfRequire(! tunnelNotifyPending(tester, line, true, kNotifyDelivery) &&
                       ls->request_send_scheduled == (wid != 0),
                   "quiescence retained or ran the request notification");
        discard tosSetCurrentWorker(previous_wid);
    }

    for (wid_t wid = 0; wid < kWorkerCount; ++wid)
    {
        const wid_t previous_wid = tosSetCurrentWorker(wid);
        twfDrainWorkerDispatch(&env.workers[wid]);
        testerclientTunnelOnWorkerStop(tester, wid);
        twfRequireLineStateZeroed(packet_lines[wid], tester, "packet worker Stop left TesterClient state behind");
        twfRequirePacketHold(packet_lines[wid]);
        discard tosSetCurrentWorker(previous_wid);
    }

    twfRequireEqualU32(twfRecycleCount() - recycles_before, 0, "packet sender retained a synthetic receive buffer");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    /* onDestroy runs after owner-worker drains and must not revisit their pools. */
    testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    tosWorkerEnvTeardown(&env);
}

static void residualPacketStateDestroyBody(void *argument)
{
    const bool terminal_scalars_only = (uintptr_t) argument != 0;

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the residual TesterClient fixture");

    tunnel_chain_t        *chain = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, env.count);
    testerclient_tstate_t *ts    = tunnelGetState(tester);
    ts->packet_mode              = true;

    // Leave only the second worker's slot dirty and check it from the coordinator.
    const wid_t            previous = tosSetCurrentWorker(1);
    line_t                *packet   = tunnelchainGetWorkerPacketLine(chain, 1);
    testerclient_lstate_t *ls       = lineGetState(packet, tester);
    if (terminal_scalars_only)
    {
        ls->request_tx_index               = 11;
        ls->response_rx_index              = 11;
        ls->packet_stateless_response_mask = UINT32_C(2047);
        ls->request_complete               = true;
        ls->response_complete              = true;
    }
    else
    {
        testerclientLinestateInitialize(ls);
        ls->request_send_scheduled = true;
    }

    discard tosSetCurrentWorker(previous);
    testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsUndrainedFinalizedPacketState(void)
{
    twfSetCase("testerclient Destroy rejects undrained finalized packet state");
    tosResetProcessApi(true);
    tosRequireChildExit("the undrained packet sender", residualPacketStateDestroyBody, NULL, kTosChildDirectAbort);
    tosRequireChildExit("terminal packet scalars after work settled",
                        residualPacketStateDestroyBody,
                        (void *) (uintptr_t) 1,
                        kTosChildDirectAbort);
    tosResetProcessApi(true);
}

typedef enum testerclient_finalized_geometry_case_e
{
    kTesterClientFinalizedGeometryMissingSlots,
    kTesterClientFinalizedGeometryMissingPacketSlot,
    kTesterClientFinalizedGeometryOutOfRangeWorker,
    kTesterClientFinalizedGeometryWrongCurrentWorker,
    kTesterClientFinalizedGeometryPacketModeWithoutPacketTopology,
    kTesterClientFinalizedGeometryDestroyMissingSlots,
    kTesterClientFinalizedGeometryDestroyMissingPacketSlot,
    kTesterClientFinalizedGeometryDestroyWrongPacketOwner,
    kTesterClientFinalizedGeometryDestroyPacketModeWithoutPacketTopology,
} testerclient_finalized_geometry_case_e;

static void finalizedPacketGeometryAbortBody(void *argument)
{
    const testerclient_finalized_geometry_case_e geometry =
        (testerclient_finalized_geometry_case_e) (uintptr_t) argument;

    enum
    {
        kChainWorkers = 2
    };

    tos_worker_env_t env;
    // Keep an extra registered worker for the out-of-range slot case.
    tosWorkerEnvSetup(&env, kChainWorkers + 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerclient_tstate_t), sizeof(testerclient_lstate_t));
    twfRequire(tester != NULL, "failed to create the finalized-geometry TesterClient fixture");

    // A valid stream-only chain isolates the tester's requirement for a packet line.
    const bool packet_chain = geometry != kTesterClientFinalizedGeometryPacketModeWithoutPacketTopology &&
                              geometry != kTesterClientFinalizedGeometryDestroyPacketModeWithoutPacketTopology;
    tunnel_chain_t        *chain = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, packet_chain, kChainWorkers);
    testerclient_tstate_t *ts    = tunnelGetState(tester);
    ts->packet_mode              = true;

    switch (geometry)
    {
    case kTesterClientFinalizedGeometryMissingSlots:
        chain->packet_lines = NULL;
        testerclientTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterClientFinalizedGeometryMissingPacketSlot:
        chain->packet_lines[0] = NULL;
        testerclientTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterClientFinalizedGeometryOutOfRangeWorker:
        discard tosSetCurrentWorker(kChainWorkers);
        testerclientTunnelOnWorkerStop(tester, kChainWorkers);
        break;
    case kTesterClientFinalizedGeometryWrongCurrentWorker:
        testerclientTunnelOnWorkerStop(tester, 1);
        break;
    case kTesterClientFinalizedGeometryPacketModeWithoutPacketTopology:
        testerclientTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterClientFinalizedGeometryDestroyMissingSlots:
        chain->packet_lines = NULL;
        testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterClientFinalizedGeometryDestroyMissingPacketSlot:
        chain->packet_lines[1] = NULL;
        testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterClientFinalizedGeometryDestroyWrongPacketOwner:
        chain->packet_lines[0] = chain->packet_lines[1];
        testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterClientFinalizedGeometryDestroyPacketModeWithoutPacketTopology:
        testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    }
}

static void caseFinalizedPacketGeometryAborts(void)
{
    twfSetCase("testerclient finalized packet geometry is release-fatal");
    tosResetProcessApi(true);

    tosRequireChildExit("missing finalized packet-line slots",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("a missing finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("an out-of-range finalized packet worker",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryOutOfRangeWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("a foreign worker Stop callback",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryWrongCurrentWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("packet mode with a stream-only topology",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryPacketModeWithoutPacketTopology,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing finalized packet-line slots",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryDestroyMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing a finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryDestroyMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy with a wrong-owner finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryDestroyWrongPacketOwner,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy packet mode with a stream-only topology",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterClientFinalizedGeometryDestroyPacketModeWithoutPacketTopology,
                        kTosChildDirectAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category D: the same Finish on a persistent worker packet line
// ---------------------------------------------------------------------------

static void packetModeFinishBody(void *argument)
{
    discard argument;

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, true);

    testerclient_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ls->response_complete     = false;

    tunnelPrevDownstreamFinish(fixture.next, fixture.line);
}

static void casePacketModeFinishAborts(void)
{
    twfSetCase("testerclient packet-mode Finish is a packet-line contract violation");

    // A packet line lives for the whole process, so this branch must never reach
    // the orderly helper and must never destroy the line. The handoff is
    // available, so landing on the direct abort proves it was not consulted.
    tosResetProcessApi(true);
    tosRequireChildExit("the packet-mode Finish", packetModeFinishBody, NULL, kTosChildDirectAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category D: an impossible payload-generator state
// ---------------------------------------------------------------------------

static void payloadGeneratorInvariantBody(void *argument)
{
    discard argument;

    testerclient_fixture_t fixture;
    fixtureSetup(&fixture, true);

    // Packet mode may never split a chunk, so asking for less than chunk 1's
    // full size is a scheduling violation rather than anything a peer can
    // provoke.
    twfRequire(testerclientGetChunkSize(fixture.tester, 1) > 1U, "chunk 1 must be splittable to drive this case");
    discard testerclientCreatePayload(fixture.tester, fixture.line, 1, 0, 1, kTesterClientDirectionRequest);
}

static void casePayloadGeneratorInvariantAborts(void)
{
    twfSetCase("testerclient impossible payload-generator state");

    // The handoff would be accepted, so reaching the abort proves the branch
    // never consults the orderly helper at all.
    tosResetProcessApi(true);
    tosRequireChildExit("the payload-generator invariant", payloadGeneratorInvariantBody, NULL, kTosChildDirectAbort);

    tosResetProcessApi(true);
}

static void casePacketConsumerAffinity(bool enabled)
{
    twfSetCase("testerclient establishes optional packet consumer affinity");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);
    cJSON *settings = cJSON_Parse("{\"packet-mode\":true,\"chunk-count\":3,\"packet-ipv4\":{\"transport\":\"tcp\","
                                  "\"source-ip\":\"192.0.2.1\",\"dest-ip\":\"198.51.100.1\"}}");
    twfRequire(settings != NULL, "could not create packet affinity settings");
    cJSON_AddBoolToObject(cJSON_GetObjectItemCaseSensitive(settings, "packet-ipv4"), "worker-affine-flow", enabled);
    node_t    node   = {.node_settings_json = settings};
    tunnel_t *tester = testerclientTunnelCreate(&node);
    twfRequire(tester != NULL, "packet tester constructor failed");
    testerclient_tstate_t *ts = tunnelGetState(tester);
    twfRequire((ts->downstream_affinity != NULL) == enabled, "affinity configuration was ignored");
    node.type                    = (char *) "Tester";
    tunnel_chain_t *chain        = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, 2);
    line_t        **packet_lines = chain->packet_lines;
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        testerclient_lstate_t *ls = lineGetState(packet_lines[wid], tester);
        testerclientLinestateInitialize(ls);
        ls->request_complete = true;
        ls->request_tx_index = ts->chunk_count;
    }
    testWorkerBindWID(1);
    sbuf_t *packet = testerclientCreatePayload(
        tester, packet_lines[1], 0, 0, testerclientGetChunkSize(tester, 0), kTesterClientDirectionResponse);
    wid_t owner;
    twfRequire(deviceFlowAffineWID(sbufGetRawPtr(packet), sbufGetLength(packet), &owner),
               "test packet has no flow tuple");
    if (enabled)
        twfRequire(owner == 1, "worker-affine tuple does not identify its originating tester slot");
    const wid_t ingress = (wid_t) (1U - owner);
    testWorkerBindWID(ingress);
    tunnelDownstreamPayload(tester, packet_lines[ingress], packet);
    testerclient_lstate_t *incoming = lineGetState(packet_lines[ingress], tester);
    testerclient_lstate_t *selected = lineGetState(packet_lines[owner], tester);
    twfRequire(incoming->response_rx_index == (enabled ? 0 : 1), "unexpected progress on the arrival worker");
    tosPumpWorker(&env, owner);
    twfRequire(selected->response_rx_index == (enabled ? 1 : 0), "consumer selected the wrong worker slot");
    tosRequireNoProcessApiCall();
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        drainWorker(tester);
    }
    testerclientTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    tosWorkerEnvTeardown(&env);
}

int main(void)
{
    casePacketResponseDuringPause(false);
    casePacketResponseDuringPause(true);
    caseDefaultStreamRequestTurns(false, false);
    caseDefaultStreamRequestTurns(true, false);
    caseDefaultStreamRequestTurns(true, true);
    caseZeroDelayRequestBursts();
    caseQueuedPacketPause(false);
    caseQueuedPacketPause(true);
    casePacketConsumerAffinity(true);
    casePacketConsumerAffinity(false);
    caseSynchronousEstPreservesPacketStartDelay();
    caseCorruptChecksumVerificationPreservesInput();
    caseSynchronousStartRefusalPropagatesStartupStatus();
    caseAcceptedQueuedTimerAdmissionClosureUsesCleanup();
    casePacketStartRefusalDoesNotArmWatchdog();
    caseDelayedPacketStartRefusalDoesNotArmWatchdog();
    caseOwnedStartup();
    caseEarlyResponseDuringPause(kEarlyTimeout);
    caseEarlyResponseDuringPause(kEarlyResume);
    caseEarlyResponseDuringPause(kEarlyPeerFinish);
    caseEarlyResponseDuringPause(kEarlyDeliveryRelease);
    caseEarlyResponseDuringPause(kEarlyDeliveryTimeout);
    caseDelayedSplitRequestRefusalClosesLine();
    caseRepeatedEstPreservesSplitRequestDelay();
    casePacketResponseMismatch();
    caseStreamResponseMismatch();
    casePartialResponseMismatch();
    caseRefusedHandoffAborts();
    caseTerminalDownstreamFinishClosesOwnedLine();
    casePacketModeFinishAborts();
    casePayloadGeneratorInvariantAborts();
    caseSuccessfulDownstreamFinishClosesBeforeSweep();
    caseWorkerStopClosesUnscheduledOwnedLine();
    casePacketWorkerStopSettlesOwnerState();
    caseDestroyRejectsUndrainedFinalizedPacketState();
    caseFinalizedPacketGeometryAborts();

    printf("testerclient_orderly_shutdown_test: all cases passed\n");
    return 0;
}
