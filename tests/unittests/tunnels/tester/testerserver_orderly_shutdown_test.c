/*
 * Covers: testerserver orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseIncompleteFinishDestroysLineState, casePacketRequestMismatch,
 * caseStatelessPacketRequestMismatch, casePacketResponseScheduleRefusalKeepsStateForWorkerStop,
 * caseBorrowedResponseScheduleRefusalFinishesOwner, caseBorrowedDelayedSplitRefusalFinishesOwner,
 * caseStreamRequestMismatch, caseRefusedHandoffAborts; the driver lists the remaining cases
 * CTest: waterwall.testerserver_orderly_shutdown_test_unit
 */
/*
 * TesterServer runtime-verdict failure injection.
 *
 * The mirror image of the TesterClient cases: a peer that sends the wrong
 * request bytes is a runtime verdict that recycles its buffer and requests an
 * orderly shutdown, while an impossible payload-generator state and the death
 * of a persistent worker packet line are invariants that must hard-abort.
 */
#include "TesterServer/interface.h"
#include "TesterServer/structure.h"
#include "fixtures/payload_gate.h"
#include "tunnel_progress.h"

#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

enum
{
    kTestLargeBufferSize = 1 << 20,
    // Packet mode responses are always taken from the small pool, so it has to
    // hold a maximum-length packet.
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    // Five chunks give a 64-byte packet chunk and a 32-byte stream chunk, both
    // far too wide for one corrupted byte to accidentally match another flow id.
    kTestChunkCount       = 5,
    kTestPacketChunkIndex = 4,
    kTestStreamChunkIndex = 3
};

typedef struct testerserver_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *tester;
    tunnel_t        *next;
    line_t          *line;
} testerserver_fixture_t;

static bool         refuse_next_line_task;
static bool         refuse_next_delayed_line_task;
static unsigned int line_task_submissions;
static unsigned int delayed_line_task_submissions;

line_task_submit_result_e __real_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel);
line_task_submit_result_e __real_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);

line_task_submit_result_e __wrap_lineScheduleTask(line_t *const line, LineTaskFnNoBuf task, tunnel_t *t,
                                                  LineTaskCancelFn on_cancel)
{
    line_task_submissions += 1U;
    if (! refuse_next_line_task)
    {
        return __real_lineScheduleTask(line, task, t, on_cancel);
    }

    refuse_next_line_task = false;
    lineRef(line);
    if (on_cancel != NULL)
    {
        on_cancel(t, line, kLineTaskCancelEnqueueFailure);
    }
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel)
{
    delayed_line_task_submissions += 1U;
    if (! refuse_next_delayed_line_task)
    {
        return __real_lineScheduleDelayedTask(line, task, delay_ms, t, on_cancel);
    }

    refuse_next_delayed_line_task = false;
    lineRef(line);
    if (on_cancel != NULL)
    {
        on_cancel(t, line, kLineTaskCancelAdmissionClosed);
    }
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

static void fixtureSetup(testerserver_fixture_t *fixture, bool packet_mode, bool packet_stateless)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, kTestLargeBufferSize, kTestSmallBufferSize, 0);

    fixture->prev   = twfCreatePrevTunnel(&fixture->trace);
    fixture->tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(fixture->tester != NULL, "failed to create the TesterServer tunnel");
    fixture->next = twfCreateNextTunnel(&fixture->trace);

    tunnelBind(fixture->prev, fixture->tester);
    tunnelBind(fixture->tester, fixture->next);

    testerserver_tstate_t *ts = tunnelGetState(fixture->tester);
    ts->chunk_count           = kTestChunkCount;
    ts->packet_mode           = packet_mode;
    ts->packet_stateless      = packet_stateless;
    ts->split_payload_burst   = 1;

    fixture->tester->fnInitU    = testerserverTunnelUpstreamInit;
    if (! packet_mode)
    {
        fixture->tester->onRetryDownstream = testerserverOnProduce;
    }
    fixture->tester->onLineCleanup = testerserverCleanup;
    fixture->tester->onProtocolProgress = testerserverPacketSettled;
    fixture->tester->fnFinishU     = testerserverTunnelUpstreamFinish;
    fixture->tester->fnPayloadU = testerserverTunnelUpstreamPayload;
    fixture->tester->fnPayloadD = testerserverTunnelDownstreamPayload;
    tunnel_chain_t *chain =
        twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->tester, fixture->next}, 3, packet_mode);
    fixture->line = packet_mode ? chain->packet_lines[0] : twfObservedLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
}

static void fixtureTeardown(testerserver_fixture_t *fixture)
{
    tunnel_chain_t *chain = fixture->tester->chain;
    if (chain->contains_packet_node)
        testerserverTunnelOnWorkerStop(fixture->tester, 0, wwLifecycleProcessShutdown());
    else
        twfReleaseObservedLine(fixture->line);
    twfChainDestroy(chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->tester);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

/**
 * Build a well-formed request chunk and flip one byte, which is what a
 * misbehaving peer produces.
 */
static sbuf_t *makeCorruptRequest(testerserver_fixture_t *fixture, uint8_t chunk_index)
{
    sbuf_t *buf = testerserverCreatePayload(fixture->tester,
                                            fixture->line,
                                            chunk_index,
                                            0,
                                            testerserverGetChunkSize(fixture->tester, chunk_index),
                                            kTesterServerDirectionRequest);
    twfRequire(buf != NULL, "the payload generator must never return NULL");

    uint8_t *bytes = sbufGetMutablePtr(buf);
    bytes[sbufGetLength(buf) - 1U] ^= 0xFFU;
    return buf;
}

static void requireVerdictLeftNothingBehind(testerserver_fixture_t *fixture)
{
    tosRequireAcceptedRequest(1);
    twfRequireNoLeakedBuffers();
    twfRequireEqualU32(fixture->trace.prev_payload, 0, "a failed verdict must not answer the peer");
    twfRequireEqualU32(fixture->trace.next_payload, 0, "a failed verdict must not forward upstream");

    testerserver_lstate_t *ls = lineGetState(fixture->line, fixture->tester);
    twfRequireEqualU32(bufferqueueGetEntryCount(&ls->response_queue), 0, "a failed verdict must not queue a response");
    twfRequire(! ls->response_ready, "a failed verdict must not mark the request verified");
}

static void requireTesterStateDestroyed(testerserver_fixture_t *fixture)
{
    const uint8_t *bytes = lineGetState(fixture->line, fixture->tester);
    const size_t   size  = tunnelGetCorrectAlignedLineStateSize(sizeof(testerserver_lstate_t));

    for (size_t i = 0; i < size; ++i)
    {
        twfRequire(bytes[i] == 0, "a terminal Finish verdict must destroy the complete TesterServer line state");
    }
}

// ---------------------------------------------------------------------------
// Category B: an incomplete stream ends before verification
// ---------------------------------------------------------------------------

static void caseIncompleteFinishDestroysLineState(void)
{
    twfSetCase("testerserver incomplete finish");
    tosResetProcessApi(true);

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, false, false);

    tunnelCloseFrom(fixture.prev, fixture.line);

    tosRequireAcceptedRequest(1);
    requireTesterStateDestroyed(&fixture);

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: a packet-mode request mismatch
// ---------------------------------------------------------------------------

static void casePacketRequestMismatch(void)
{
    twfSetCase("testerserver packet request mismatch");
    tosResetProcessApi(true);

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, false);

    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    // Chunk 0 only carries the flow id, so a verifiable chunk index is needed.
    ls->request_rx_index = kTestPacketChunkIndex;

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *request         = makeCorruptRequest(&fixture, kTestPacketChunkIndex);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, request);

    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the request buffer must be recycled exactly once");
    requireVerdictLeftNothingBehind(&fixture);
    twfRequireEqualU32(ls->request_rx_index, kTestPacketChunkIndex, "a failed verdict must not advance the index");

    fixtureTeardown(&fixture);
}

// ---------------------------------------------------------------------------
// Category B: a stateless packet-mode request mismatch
// ---------------------------------------------------------------------------

static void caseStatelessPacketRequestMismatch(void)
{
    twfSetCase("testerserver stateless packet request mismatch");
    tosResetProcessApi(true);

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, true);

    const uint32_t recycles_before = twfRecycleCount();
    // The stateless path infers the chunk index from the packet size and then
    // tries every flow id, so a corrupted wide chunk cannot match any of them.
    sbuf_t *request = makeCorruptRequest(&fixture, kTestPacketChunkIndex);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, request);

    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the request buffer must be recycled exactly once");
    requireVerdictLeftNothingBehind(&fixture);

    fixtureTeardown(&fixture);
}

static void configurePacketTransport(testerserver_fixture_t *fixture, testerserver_packet_ipv4_transport_e transport)
{
    testerserver_tstate_t *ts   = tunnelGetState(fixture->tester);
    ts->packet_ipv4_mode        = true;
    ts->packet_ipv4_transport   = transport;
    ts->packet_ipv4_protocol    = transport == kTesterServerPacketIpv4TransportTcp   ? IP_PROTO_TCP
                                  : transport == kTesterServerPacketIpv4TransportUdp ? IP_PROTO_UDP
                                                                                     : IP_PROTO_ICMP;
    ts->packet_ipv4_ttl         = 64;
    ts->packet_ipv4_source_addr = lwip_htonl(0xc0000201U);
    ts->packet_ipv4_dest_addr   = lwip_htonl(0xc0000202U);
}

static void caseFirstTransportChunkVerifiesPayload(void)
{
    const testerserver_packet_ipv4_transport_e transports[] = {kTesterServerPacketIpv4TransportUdp,
                                                               kTesterServerPacketIpv4TransportIcmp};
    for (size_t i = 0; i < ARRAY_SIZE(transports); ++i)
    {
        twfSetCase("testerserver first transport chunk verifies bytes after its flow marker");
        testerserver_fixture_t fixture;
        fixtureSetup(&fixture, true, false);
        configurePacketTransport(&fixture, transports[i]);
        testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
        ls->flow_id               = 7;
        sbuf_t *request           = testerserverCreatePayload(fixture.tester,
                                                    fixture.line,
                                                    0,
                                                    0,
                                                    testerserverGetChunkSize(fixture.tester, 0),
                                                    kTesterServerDirectionRequest);
        ls->flow_id               = 0;
        twfRequire(testerserverVerifyChunk(
                       fixture.tester, fixture.line, request, 0, kTesterServerDirectionRequest, NULL, NULL, NULL),
                   "valid first transport chunk was rejected");
        twfRequireEqualU32(ls->flow_id, 7, "first transport chunk did not learn its flow marker");

        sbufGetMutablePtr(request)[IP_HLEN + sizeof(struct udp_hdr) + 1U] ^= 0x80U;
        twfRequire(calcFullPacketChecksum(sbufGetMutablePtr(request), sbufGetLength(request)),
                   "corrupt first-chunk checksum rebuild failed");
        twfRequire(! testerserverVerifyChunk(
                       fixture.tester, fixture.line, request, 0, kTesterServerDirectionRequest, NULL, NULL, NULL),
                   "first transport chunk accepted corrupt payload after its flow marker");
        lineReuseBuffer(fixture.line, request);
        fixtureTeardown(&fixture);
        twfRequireNoLeakedBuffers();
    }
}

static void caseStatelessCorruptChecksumIsNotRepaired(void)
{
    const struct
    {
        testerserver_packet_ipv4_transport_e transport;
        uint32_t                             checksum_offset;
    } cases[] = {{kTesterServerPacketIpv4TransportTcp, IP_HLEN + 16U},
                 {kTesterServerPacketIpv4TransportUdp, IP_HLEN + 6U},
                 {kTesterServerPacketIpv4TransportIcmp, IP_HLEN + 2U}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        for (unsigned ip_checksum = 0; ip_checksum < 2; ++ip_checksum)
        {
            twfSetCase("testerserver stateless flow trials cannot repair a corrupt checksum");
            tosResetProcessApi(true);
            testerserver_fixture_t fixture;
            fixtureSetup(&fixture, true, true);
            configurePacketTransport(&fixture, cases[i].transport);
            testerserver_lstate_t *ls      = lineGetState(fixture.line, fixture.tester);
            ls->flow_id                    = 1;
            ls->packet_paused              = true;
            sbuf_t        *request         = testerserverCreatePayload(fixture.tester,
                                                        fixture.line,
                                                        1,
                                                        0,
                                                        testerserverGetChunkSize(fixture.tester, 1),
                                                        kTesterServerDirectionRequest);
            const uint32_t checksum_offset = ip_checksum ? 10U : cases[i].checksum_offset;
            sbufGetMutablePtr(request)[checksum_offset] ^= 0x80U;
            ls->flow_id = 0;

            uint8_t original[64];
            twfRequire(sbufGetLength(request) <= sizeof(original), "checksum fixture exceeds snapshot capacity");
            memoryCopy(original, sbufGetRawPtr(request), sbufGetLength(request));
            twfRequire(! testerserverVerifyChunk(
                           fixture.tester, fixture.line, request, 1, kTesterServerDirectionRequest, NULL, NULL, NULL),
                       "direct verification accepted corrupt checksum");
            twfRequire(memoryEqual(original, sbufGetRawPtr(request), sbufGetLength(request)),
                       "rejected packet checksum verification modified its input");

            tunnelNextUpstreamPayload(fixture.prev, fixture.line, request);
            requireVerdictLeftNothingBehind(&fixture);
            twfRequireEqualU32(ls->request_rx_index, 0, "corrupt checksum advanced the stateless request count");
            fixtureTeardown(&fixture);
        }
    }
}

// ---------------------------------------------------------------------------
// Packet-line task refusal is a verdict, never a packet Finish
// ---------------------------------------------------------------------------

static void casePacketResponseScheduleRefusalKeepsStateForWorkerStop(void)
{
    twfSetCase("testerserver packet response schedule refusal");
    tosResetProcessApi(true);

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, false);

    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ls->response_to_next      = false;
    bufferqueuePushBack(&ls->response_queue,
                        testerserverCreatePayload(fixture.tester,
                                                  fixture.line,
                                                  0,
                                                  0,
                                                  testerserverGetChunkSize(fixture.tester, 0),
                                                  kTesterServerDirectionResponse));

    line_task_submissions = 0;
    refuse_next_line_task = true;
    testerserverScheduleResponseSend(fixture.tester, fixture.line, ls);

    tosRequireAcceptedRequest(1);
    twfRequirePacketHold(fixture.line);
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "schedule refusal emitted a packet-line Finish");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "schedule refusal reflected a packet-line Finish");
    twfRequire(ls->terminal_failure, "schedule refusal did not publish a terminal packet verdict");
    twfRequire(! ls->response_send_scheduled, "rejected response remained marked as scheduled");
    twfRequireEqualU32(
        bufferqueueGetEntryCount(&ls->response_queue), 1, "schedule refusal settled owner-worker queue state early");
    twfRequireEqualU32(line_task_submissions, 1, "initial response used the wrong number of task submissions");

    /* Resume or another payload root may arrive before the coordinator closes
     * this worker. Neither is allowed to restart response scheduling. */
    testerserverScheduleResponseSend(fixture.tester, fixture.line, ls);
    twfRequireEqualU32(line_task_submissions, 1, "terminal packet verdict restarted response scheduling");

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *late_request    = testerserverCreatePayload(
        fixture.tester, fixture.line, 0, 0, testerserverGetChunkSize(fixture.tester, 0), kTesterServerDirectionRequest);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, late_request);
    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, 1, "terminal packet verdict did not discard a later payload once");
    twfRequireEqualU32(
        bufferqueueGetEntryCount(&ls->response_queue), 1, "terminal packet verdict retained a later response");
    twfRequireEqualU32(line_task_submissions, 1, "late packet payload restarted response scheduling");

    fixtureTeardown(&fixture);
    twfRequireNoLeakedBuffers();
}

typedef struct testerserver_borrowed_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    node_t           node;
    tunnel_t        *owner;
    tunnel_t        *tester;
    line_t          *line;
} testerserver_borrowed_fixture_t;

static void borrowedFixtureSetupPath(testerserver_borrowed_fixture_t *fixture, const char *settings, tunnel_t *middle)
{
    memoryZero(fixture, sizeof(*fixture));
    tosResetProcessApi(true);
    tosWorkerEnvSetup(&fixture->env, 1, kTestLargeBufferSize, kTestSmallBufferSize);
    fixture->node.node_settings_json = cJSON_Parse(settings);
    twfRequire(fixture->node.node_settings_json != NULL, "invalid borrowed TesterServer fixture settings");
    fixture->owner  = twfCreatePrevTunnel(&fixture->trace);
    fixture->tester = testerserverTunnelCreate(&fixture->node);
    twfRequire(fixture->tester != NULL, "failed to create the borrowed TesterServer fixture");
    fixture->node.type = (char *) "TesterServer";
    if (middle != NULL)
    {
        tunnelBind(fixture->owner, middle);
        tunnelBind(middle, fixture->tester);
        twfChainCreate((tunnel_t *[]) {fixture->owner, middle, fixture->tester}, 3, false);
    }
    else
    {
        tunnelBind(fixture->owner, fixture->tester);
        twfChainCreate((tunnel_t *[]) {fixture->owner, fixture->tester}, 2, false);
    }
    fixture->line                 = twfObservedLine(fixture->owner);
    line_task_submissions         = 0;
    delayed_line_task_submissions = 0;
}

static void borrowedFixtureSetup(testerserver_borrowed_fixture_t *fixture, const char *settings)
{
    borrowedFixtureSetupPath(fixture, settings, NULL);
}

static void borrowedFixtureTeardown(testerserver_borrowed_fixture_t *fixture)
{
    twfRequire(! lineIsAlive(fixture->line), "borrowed TesterServer line did not reach its owner");
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->owner->chain);
    testerserverTunnelDestroy(fixture->tester, wwLifecycleProcessShutdown());
    tunnelDestroy(fixture->owner);
    cJSON_Delete(fixture->node.node_settings_json);
    twfRequireNoLeakedBuffers();
    tosWorkerEnvTeardown(&fixture->env);
}

static void submitRequestChunk(tunnel_t *source, tunnel_t *tester, line_t *line, uint8_t index)
{
    sbuf_t *chunk = testerserverCreatePayload(
        tester, line, index, 0, testerserverGetChunkSize(tester, index), kTesterServerDirectionRequest);
    tunnelNextUpstreamPayload(source, line, chunk);
}

static input_result_t extraRequestOnFirstReply(tunnel_t *source, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(source, line, buf);
    if (twfTrace(source)->prev_payload == 1)
    {
        submitRequestChunk(source, source->next, line, 0);
        tosRequireNoProcessApiCall();
    }
    return kInputReady;
}

static void casePacketFailureDuringResponse(void)
{
    twfSetCase("testerserver packet verdict stops an active sender before its second reply");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);
    twf_trace_t trace = {0};
    node_t      node  = {.type               = (char *) "TesterServer",
                         .node_settings_json = cJSON_Parse("{\"packet-mode\":true,\"chunk-count\":2}")};
    twfRequire(node.node_settings_json != NULL, "invalid packet settings");
    tunnel_t *tester = testerserverTunnelCreate(&node);
    twfRequire(tester != NULL, "could not create packet server");
    tunnel_t *source   = twfCreatePrevTunnel(&trace);
    source->fnPayloadD = extraRequestOnFirstReply;
    tunnelBind(source, tester);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {source, tester}, 2, true);
    line_t         *line  = tunnelchainGetWorkerPacketLine(chain, 0);
    tunnelNextUpstreamInit(source, line);
    line_task_submissions = 0;
    submitRequestChunk(source, tester, line, 0);
    submitRequestChunk(source, tester, line, 1);
    testerserver_lstate_t *ls = lineGetState(line, tester);
    twfRequireEqualU32(bufferqueueGetEntryCount(&ls->response_queue), 2, "expected two queued replies");
    tosPumpWorker(&env, 0);

    tosRequireAcceptedRequest(1);
    twfRequireEqualU32(trace.prev_payload, 1, "packet sender continued after a terminal verdict");
    twfRequireEqualU32(line_task_submissions, 1, "terminal packet verdict restarted progress");
    twfRequire(ls->terminal_failure && ! ls->response_sent && ! ls->response_send_scheduled,
               "packet sender reported completion or kept its task after failure");
    twfRequireEqualU32(bufferqueueGetEntryCount(&ls->response_queue), 1, "missing unsent reply at worker Stop");
    twfRequire(lineIsAlive(line) && trace.prev_finish == 0, "verdict closed the worker packet line");
    testerserverTunnelOnWorkerStop(tester, 0, wwLifecycleProcessShutdown());
    twfRequireLineStateZeroed(line, tester, "worker Stop retained the failed response queue");
    twfRequireNoLeakedBuffers();
    testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelDestroy(source);
    tunnelchainDestroy(chain);
    cJSON_Delete(node.node_settings_json);
    tosWorkerEnvTeardown(&env);
}

static void caseBorrowedResponseScheduleRefusalFinishesOwner(void)
{
    twfSetCase("testerserver borrowed response schedule refusal finishes its owner");
    testerserver_borrowed_fixture_t fixture;
    borrowedFixtureSetup(&fixture, "{\"chunk-count\":1}");
    tunnelNextUpstreamInit(fixture.owner, fixture.line);

    refuse_next_line_task = true;
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);

    tosRequireAcceptedRequest(1);
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "response refusal retained TesterServer state");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "response refusal did not finish toward the real owner");
    twfRequireEqualU32(line_task_submissions, 1, "response refusal used the wrong number of task submissions");
    twfRequireEqualU32(delayed_line_task_submissions, 0, "response refusal armed later response work");

    borrowedFixtureTeardown(&fixture);
}

static void caseBorrowedDelayedSplitRefusalFinishesOwner(void)
{
    twfSetCase("testerserver borrowed delayed split refusal finishes its owner");
    testerserver_borrowed_fixture_t fixture;
    borrowedFixtureSetup(&fixture, "{\"chunk-count\":2,\"max-payload-size\":1,\"split-payload-delay-ms\":10000}");
    tunnelNextUpstreamInit(fixture.owner, fixture.line);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 1);

    refuse_next_delayed_line_task = true;
    tosPumpWorker(&fixture.env, 0);

    tosRequireAcceptedRequest(1);
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "delayed split refusal retained its latch or state");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "delayed split fixture did not send one partial response");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "delayed split refusal did not finish toward the real owner");
    twfRequireEqualU32(line_task_submissions, 1, "delayed split refusal armed extra immediate response work");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "delayed split refusal armed later response work");

    borrowedFixtureTeardown(&fixture);
}

static input_result_t finishOnResponse(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(owner, line, buf);
    tunnelCloseFrom(owner, line);
    return kInputReady;
}

static void caseDefaultStreamResponseTurns(bool blocked, bool abort_line)
{
    twfSetCase("TesterServer yields between ordinary response buffers even without pressure");
    testerserver_borrowed_fixture_t f;
    tunnel_t                       *relay = tunnelCreate(NULL, 0, 0);
    twfRequire(relay != NULL, "could not create response relay");
    borrowedFixtureSetupPath(&f, "{\"chunk-count\":2}", relay);
    tunnelNextUpstreamInit(f.owner, f.line);
    submitRequestChunk(f.owner, f.tester, f.line, 0);
    submitRequestChunk(f.owner, f.tester, f.line, 1);
    twf_payload_gate_t gate = {0};
    if (blocked)
    {
        // A protocol waiting for control traffic keeps its producer
        // running while ordinary output queues at the next receiver.
        tunnelRequireControlInput(relay, f.line, false, true);
        twfParkPayload(&gate, f.owner, f.line, false);
    }
    testerserver_lstate_t *ls = lineGetState(f.line, f.tester);
    for (unsigned i = 1; i <= 2; ++i)
    {
        discard wloopProcessEvents(f.env.loops[0], 0);
        if (blocked)
            twfRequire(! f.trace.prev_payload && ls->response_tx_index == i &&
                           lineQueuedPayloadCount(f.line, false) == i,
                       "response did not reserve one queued buffer per turn");
        else
            twfRequireEqualU32(f.trace.prev_payload, i, "expected one response buffer per turn");
    }
    if (blocked)
    {
        twfRequire(ls->response_sent && ! ls->response_send_scheduled, "last queued response left a live sender");
        if (abort_line)
        {
            tunnelFailLine(f.owner, f.line);
            tosRequireAcceptedRequest(1);
            twfRequire(! lineIsAlive(f.line) && ! f.trace.prev_finish, "Abort left the line alive or emitted Finish");
            twfRequireLineStateZeroed(f.line, f.tester, "Abort retained TesterServer sender state");
            borrowedFixtureTeardown(&f);
            tunnelDestroy(relay);
            return;
        }
        twfReleasePayload(&gate);
        twfRequireEqualU32(f.trace.prev_payload, 2, "unblocking lost or duplicated a response buffer");
    }
    tunnelCloseFrom(f.owner, f.line);
    tosRequireNoProcessApiCall();
    borrowedFixtureTeardown(&f);
    tunnelDestroy(relay);
}

static void caseBorrowedFinishOnFinalResponse(void)
{
    twfSetCase("testerserver owner finishes while accepting the final response byte");
    testerserver_borrowed_fixture_t fixture;
    borrowedFixtureSetup(&fixture, "{\"chunk-count\":1}");
    fixture.owner->fnPayloadD = finishOnResponse;
    tunnelNextUpstreamInit(fixture.owner, fixture.line);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);
    tosPumpWorker(&fixture.env, 0);
    tosRequireNoProcessApiCall();
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, 1, "owner did not receive the complete response");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "TesterServer reflected Finish to its owner");
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "completed response retained TesterServer state");
    borrowedFixtureTeardown(&fixture);
}

static input_result_t resumeAndSubmitNextRequest(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(owner, line, buf);
    if (twfTrace(owner)->prev_payload == 1)
    {
        const testerserver_borrowed_fixture_t *fixture =
            container_of(twfTrace(owner), testerserver_borrowed_fixture_t, trace);
        submitRequestChunk(owner, fixture->tester, line, 1);
        tunnelHoldPressure(owner, line, false);
        tunnelReleaseInput(owner, line, false);
    }
    return kInputReady;
}

static void expireSplitTimer(tos_worker_env_t *env)
{
    twfRequireEqualU32(twfComponentTimers(env->loops[0]), 1, "split response needs exactly one continuation");
    TIMER_ENTRY(env->loops[0]->timers.root)->next_timeout = 0;
}

static void fireSplitTimer(tos_worker_env_t *env)
{
    expireSplitTimer(env);
    tosPumpWorker(env, 0);
}

static void caseBorrowedSplitResumePreservesDelay(bool through_relay)
{
    twfSetCase(through_relay ? "testerserver preserves the split timer through a passive relay"
                             : "testerserver reentrant request and a release preserve the split timer");
    testerserver_borrowed_fixture_t fixture;
    // The reversing request can wait one hop away from the test server.
    tunnel_t *relay = through_relay ? tunnelCreate(NULL, 0, 0) : NULL;
    twfRequire(! through_relay || relay, "could not create the passive relay");
    borrowedFixtureSetupPath(&fixture,
                             "{\"chunk-count\":2,\"max-payload-size\":1,\"split-payload-burst\":1,"
                             "\"split-payload-delay-ms\":10000,\"streaming-response\":true}",
                             relay);
    fixture.owner->fnPayloadD = resumeAndSubmitNextRequest;
    tunnelNextUpstreamInit(fixture.owner, fixture.line);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);
    tosPumpWorker(&fixture.env, 0);

    twfRequireEqualU32(fixture.trace.prev_payload_bytes, 1, "nested request or a release bypassed the split delay");
    twfRequireEqualU32(line_task_submissions, 1, "nested request or a release scheduled a second response sender");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "first slice did not arm one continuation");

    fireSplitTimer(&fixture.env);
    twfRequireEqualU32(
        fixture.trace.prev_payload_bytes, 2, "first timer lost the reentrant request or exceeded its burst");
    tunnelHoldPressure(fixture.owner, fixture.line, false);
    fireSplitTimer(&fixture.env);
    twfRequire(fixture.trace.prev_payload_bytes == 2 && twfComponentTimers(fixture.env.loops[0]) == 0 &&
                   delayed_line_task_submissions == 2 && line_task_submissions == 1,
               "an expired timer sent while paused or posted another timer");
    tunnelReleaseInput(fixture.owner, fixture.line, false);
    tunnelReleaseInput(fixture.owner, fixture.line, false);
    tosPumpWorker(&fixture.env, 0);
    twfRequire(fixture.trace.prev_payload_bytes == 3 && line_task_submissions == 2 &&
                   delayed_line_task_submissions == 2,
               "repeated release lost the last byte, reset the delay or duplicated the sender");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "completed response left a split timer");
    tunnelCloseFrom(fixture.owner, fixture.line);
    tosRequireNoProcessApiCall();
    borrowedFixtureTeardown(&fixture);
    if (relay)
        tunnelDestroy(relay);
}

static input_result_t yieldBeforeNextRequest(tunnel_t *owner, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(owner, line, buf);
    if (twfTrace(owner)->prev_payload != 1)
        return kInputReady;
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(owner, line);
    submitRequestChunk(owner, owner->next, line, 1);
    return kInputReady;
}

static void caseBorrowedSplitBurstAcrossYield(void)
{
    twfSetCase("testerserver preserves the two-slice burst across a queued request");
    testerserver_borrowed_fixture_t fixture;
    borrowedFixtureSetup(&fixture,
                         "{\"chunk-count\":2,\"max-payload-size\":1,\"split-payload-burst\":2,"
                         "\"split-payload-delay-ms\":10000,\"streaming-response\":true}");
    fixture.owner->fnPayloadD = yieldBeforeNextRequest;
    tunnelNextUpstreamInit(fixture.owner, fixture.line);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);
    twfRequire(wloopProcessEvents(fixture.env.loops[0], 10) >= 0, "first response wake failed");
    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    twfRequire(
        lineRunnableEventCount(fixture.line) == 1 && ! tunnelConsumerPaused(fixture.tester, fixture.line, false) &&
            tunnelPayloadPending(fixture.line, true) && ls->split_payloads_sent == 1 &&
            fixture.trace.prev_payload_bytes == 1 && delayed_line_task_submissions == 0 && line_task_submissions == 1,
        "feedback yield lost or replaced the active sender");
    tosPumpWorker(&fixture.env, 0);
    twfRequire(fixture.trace.prev_payload_bytes == 2 && delayed_line_task_submissions == 1 &&
                   line_task_submissions == 2,
               "second slice bypassed or duplicated the inter-burst timer");
    fireSplitTimer(&fixture.env);
    twfRequire(fixture.trace.prev_payload_bytes == 3 && twfComponentTimers(fixture.env.loops[0]) == 0,
               "split continuation lost the last byte or armed another timer");
    tunnelCloseFrom(fixture.owner, fixture.line);
    tosRequireNoProcessApiCall();
    borrowedFixtureTeardown(&fixture);
}

typedef struct response_drain_s
{
    twf_trace_t trace;
    sbuf_t     *pending;
    bool        close_during_send;
} response_drain_t;

/* Queue output ahead of the owner's Finish across a real worker turn.
 * The upstream receiver must retire before that output reaches the owner. */
static input_result_t closeAfterSplitResponse(tunnel_t *middle, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    response_drain_t *drain = container_of(twfTrace(middle), response_drain_t, trace);
    twfRequire(drain->pending != NULL, "missing response at close");
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(middle, line);
    sbuf_t *buf    = drain->pending;
    drain->pending = NULL;
    tunnelPrevDownstreamPayload(middle, line, buf);
    tunnelCloseFrom(middle, line);
    return kInputReady;
}

static input_result_t holdSplitResponse(tunnel_t *middle, line_t *line, input_t *input)
{
    sbuf_t           *buf   = inputTake(input);
    response_drain_t *drain = container_of(twfTrace(middle), response_drain_t, trace);
    ++drain->trace.prev_payload;
    if (drain->close_during_send && drain->trace.prev_payload == 1)
    {
        tunnelPrevDownstreamPayload(middle, line, buf);
        return kInputReady;
    }
    twfRequire(drain->pending == NULL, "TesterServer sent Payload after local Finish");
    drain->pending = buf;
    if (drain->close_during_send)
    {
        tunnelHoldPressure(middle, line, false);
        middle->fnPayloadU = closeAfterSplitResponse;
        tunnelUpstreamPayload(middle, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    }
    return kInputReady;
}

static void caseBorrowedDelayedSplitStopsAfterLocalFinish(bool close_during_send)
{
    twfSetCase("testerserver delayed response stops when Finish retires its live borrowed line state");
    testerserver_borrowed_fixture_t fixture;
    response_drain_t drain  = {.close_during_send = close_during_send};
    tunnel_t        *middle = twfCreatePrevTunnel(&drain.trace);
    middle->fnEstD                         = tunnelDefaultDownstreamEst;
    middle->fnPayloadD                     = holdSplitResponse;
    borrowedFixtureSetupPath(
        &fixture, "{\"chunk-count\":2,\"max-payload-size\":1,\"split-payload-delay-ms\":10000}", middle);

    tunnelNextUpstreamInit(fixture.owner, fixture.line);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 0);
    submitRequestChunk(fixture.owner, fixture.tester, fixture.line, 1);
    tosPumpWorker(&fixture.env, 0);
    /* Select the delayed response before closing installs the worker's
     * independent deadline timer. Deliver both events on the next turn. */
    expireSplitTimer(&fixture.env);
    if (! close_during_send)
    {
        middle->fnPayloadU = closeAfterSplitResponse;
        tunnelNextUpstreamPayload(
            fixture.owner, fixture.line, bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.line)));
        twfRequire(lineIsAlive(fixture.line) && ! lineTunnelIsAttached(fixture.line, fixture.tester) &&
                       fixture.trace.prev_finish == 0 && lineRunnableEventCount(fixture.line) == 1 &&
                       fixture.line->backlog_count == 2,
                   "owner Finish bypassed pending output or response state remained active");
    }
    tosPumpWorker(&fixture.env, 0);

    tosRequireAcceptedRequest(1);
    twfRequireEqualU32(drain.trace.prev_payload, close_during_send ? 2 : 1, "retired TesterServer sent a later slice");
    twfRequireEqualU32(drain.trace.prev_finish, 0, "TesterServer reflected Finish to its sender");
    twfRequireEqualU32(delayed_line_task_submissions, 1, "retired TesterServer state scheduled another response");
    twfRequireEqualU32(twfComponentTimers(fixture.env.loops[0]), 0, "TesterServer retained a timer after local Finish");
    twfRequireLineStateZeroed(fixture.line, fixture.tester, "response task modified retired TesterServer state");

    twfRequire(drain.pending == NULL && fixture.trace.len >= 2 && fixture.trace.seq[fixture.trace.len - 2] == 'p' &&
                   fixture.trace.seq[fixture.trace.len - 1] == 'f',
               "owner Finish bypassed pending output");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, close_during_send ? 2 : 1, "owner lost accepted output");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "owner did not receive exactly one Finish");
    borrowedFixtureTeardown(&fixture);
    tunnelDestroy(middle);
}

// ---------------------------------------------------------------------------
// Category B: a stream-mode request mismatch
// ---------------------------------------------------------------------------

static void caseStreamRequestMismatch(void)
{
    twfSetCase("testerserver stream request mismatch");
    tosResetProcessApi(true);

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, false, false);

    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ls->request_rx_index      = kTestStreamChunkIndex;

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *request         = makeCorruptRequest(&fixture, kTestStreamChunkIndex);

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, request);

    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the rejected input must be recycled exactly once");
    requireVerdictLeftNothingBehind(&fixture);
    requireTesterStateDestroyed(&fixture);
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "failed stream verifier left the owner active");

    fixtureTeardown(&fixture);
}

static void casePartialRequestMismatch(void)
{
    twfSetCase("TesterServer checks the next byte before receiving the entire chunk");
    tosResetProcessApi(true);
    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, false, false);
    testerserver_tstate_t *ts = tunnelGetState(fixture.tester);
    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ts->chunk_count           = kTesterServerChunkCount;
    const uint8_t last        = ts->chunk_count - 1;
    ls->request_rx_index      = last;
    const uint32_t first      = 65533;
    sbuf_t        *prefix =
        testerserverCreatePayload(fixture.tester, fixture.line, last, 0, first, kTesterServerDirectionRequest);
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, prefix);
    twfRequire(lineIsAlive(fixture.line) && ls->request_rx_index == last && ls->request_rx_offset == first,
               "partial chunk did not preserve its byte offset");
    tosRequireNoProcessApiCall();
    twfRequireNoLeakedBuffers();

    sbuf_t *piece =
        testerserverCreatePayload(fixture.tester, fixture.line, last, first, 3, kTesterServerDirectionRequest);
    sbufGetMutablePtr(piece)[2] ^= 0x80;
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, piece);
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

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, false);

    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ls->request_rx_index      = kTestPacketChunkIndex;

    tunnelNextUpstreamPayload(fixture.prev, fixture.line, makeCorruptRequest(&fixture, kTestPacketChunkIndex));
}

static void caseRefusedHandoffAborts(void)
{
    twfSetCase("testerserver verdict with a refused worker-0 handoff");

    tosResetProcessApi(false);
    tosRequireChildExit("the refused-handoff verdict", refusedHandoffBody, NULL, kTosChildFallbackAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category D: an impossible payload-generator state
// ---------------------------------------------------------------------------

static void payloadGeneratorInvariantBody(void *argument)
{
    discard argument;

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, false);

    // Packet mode may never split a chunk.
    twfRequire(testerserverGetChunkSize(fixture.tester, 1) > 1U, "chunk 1 must be splittable to drive this case");
    discard testerserverCreatePayload(fixture.tester, fixture.line, 1, 0, 1, kTesterServerDirectionResponse);
}

static void casePayloadGeneratorInvariantAborts(void)
{
    twfSetCase("testerserver impossible payload-generator state");

    // The handoff would be accepted, so reaching the hard abort proves this
    // branch never consults the orderly helper.
    tosResetProcessApi(true);
    tosRequireChildExit("the payload-generator invariant", payloadGeneratorInvariantBody, NULL, kTosChildDirectAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Category D: a persistent worker packet line dies during a response send
// ---------------------------------------------------------------------------

/* Simulate losing the chain hold during response delivery. The temporary
 * callback hold still makes lineIsAlive() true until the dispatch exit. */
static input_result_t killLineOnPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(l, buf);
    twfRequire(l->is_packet_line && l->lifetime_holds == 2, "expected chain and delivery holds");
    --l->lifetime_holds;
    return kInputReady;
}

static input_result_t destroyLineOnPayload(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    inputDrop(input);
    lineReleaseUnregistered(l);
    _Exit(kTosChildReturned); // A later failure in leaveLine() would hide a missing destruction guard.
}

static void directPacketDeliveryBody(void *argument)
{
    const TunnelFlowRoutinePayload *callback = argument;
    testerserver_fixture_t          fixture;
    fixtureSetup(&fixture, true, false);
    twfRequirePacketHold(fixture.line);
    fixture.prev->fnPayloadD = *callback;
    sbuf_t *buf              = bufferpoolGetSmallBuffer(lineGetBufferPool(fixture.line));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 0;
    // No outer TesterServer life check. Only the dispatch guard can catch the lost chain hold.
    tunnelPrevDownstreamPayload(fixture.tester, fixture.line, buf);
}

static void packetLineDeathBody(void *argument)
{
    discard argument;

    testerserver_fixture_t fixture;
    fixtureSetup(&fixture, true, false);
    fixture.prev->fnPayloadD = killLineOnPayload;

    testerserver_lstate_t *ls = lineGetState(fixture.line, fixture.tester);
    ls->response_to_next      = false;
    bufferqueuePushBack(&ls->response_queue,
                        testerserverCreatePayload(fixture.tester,
                                                  fixture.line,
                                                  0,
                                                  0,
                                                  testerserverGetChunkSize(fixture.tester, 0),
                                                  kTesterServerDirectionResponse));

    ls->response_send_scheduled = true;
    testerserverResponseSendTask(fixture.tester, fixture.line);
}

static void casePacketLineDeathAborts(void)
{
    twfSetCase("testerserver packet line died during response send");

    tosResetProcessApi(true);
    tosRequireChildExit("the packet-line-death invariant", packetLineDeathBody, NULL, kTosChildDirectAbort);
    TunnelFlowRoutinePayload callback = killLineOnPayload;
    tosRequireChildExit("the packet dispatch exit guard", directPacketDeliveryBody, &callback, kTosChildDirectAbort);
    callback = destroyLineOnPayload;
    tosRequireChildExit(
        "packet destruction during delivery", directPacketDeliveryBody, &callback, kTosChildDirectAbort);

    tosResetProcessApi(true);
}

// ---------------------------------------------------------------------------
// Packet-line state must be drained by the exact owning worker
// ---------------------------------------------------------------------------

static void firstReaderPacket(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard   arg3;
    tunnel_t *reader  = arg1;
    tunnel_t *tester  = arg2;
    line_t   *line    = tunnelchainGetWorkerPacketLine(reader->chain, ((worker_t *) worker)->wid);
    sbuf_t   *request = testerserverCreatePayload(
        tester, line, 0, 0, testerserverGetChunkSize(tester, 0), kTesterServerDirectionRequest);
    tunnelPrevDownstreamPayload(reader, line, request);
}

static void casePacketHeadPreparation(bool refuse)
{
    twfSetCase(refuse ? "TesterServer rejects packet setup refusal before readers start"
                      : "TesterServer preserves the first packet from an earlier reader");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);
    node_t node    = nodeTesterServerGet();
    node.next      = (char *) "reader";
    node.hash_next = calcHashBytes(node.next, stringLength(node.next));
    node.node_settings_json =
        cJSON_Parse("{\"packet-mode\":true,\"packet-init-on-start\":true,\"chunk-count\":1,"
                    "\"packet-ipv4\":{\"source-ip\":\"192.0.2.1\",\"dest-ip\":\"198.51.100.1\"}}");
    twfRequire(node.node_settings_json != NULL, "invalid packet startup settings");
    twf_trace_t trace  = {0};
    tunnel_t   *tester = node.createHandle(&node);
    tunnel_t   *reader = twfCreateNextTunnel(&trace);
    twfRequire(tester != NULL, "failed to create packet-mode head");
    tunnelBind(tester, reader);
    tunnel_chain_t *chain = twfChainCreateForWorkers((tunnel_t *[]) {reader, tester}, 2, true, env.count);

    // The manager's head Init goes to the reader. It does not initialize TesterServer's slot.
    for (wid_t wid = 0; wid < env.count; ++wid)
        twfRequire(sendWorkerMessageForceQueueWithCleanup(
                       wid, nodemanagerInitializeLineOnTargetWorker, NULL, tester, chain->packet_lines[wid], NULL) ==
                       kWorkerMessageSubmitAccepted,
                   "failed to submit packet head Init");
    if (refuse)
        workerMessagesCloseAdmission(&env.workers[1]);
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tester->onPrepare(tester);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)) != refuse, "incorrect packet preparation result");
    if (! refuse)
    {
        // A reader earlier in storage can post its first packet from onStart.
        for (wid_t wid = 0; wid < env.count; ++wid)
            twfRequire(sendWorkerMessageForceQueueWithCleanup(wid, firstReaderPacket, NULL, reader, tester, NULL) ==
                           kWorkerMessageSubmitAccepted,
                       "failed to post the first request");
        tester->onStart(tester);
        for (wid_t wid = 0; wid < env.count; ++wid)
        {
            tosPumpWorker(&env, wid);
            twfRequireEqualU32(trace.next_init, wid + 1U, "missing reader Init");
            twfRequireEqualU32(trace.next_payload, wid + 1U, "packet setup lost the first response");
        }
    }

    const ww_lifecycle_context_t *context = refuse ? wwLifecycleStartupRollback() : wwLifecycleProcessShutdown();
    for (wid_t wid = 0; wid < env.count; ++wid)
    {
        testWorkerBindWID(wid);
        workerMessagesCloseAdmission(getWorker(wid));
        workerMessagesCleanupPending(getWorker(wid));
        tester->onWorkerStop(tester, wid, context);
        twfRequirePacketHold(chain->packet_lines[wid]);
    }
    tosRequireNoProcessApiCall();
    twfRequireNoLeakedBuffers();
    tester->onDestroy(tester, context);
    tunnelDestroy(reader);
    tunnelchainDestroy(chain);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    tosWorkerEnvTeardown(&env);
}

static void casePacketWorkerStopSettlesOwnerState(void)
{
    enum
    {
        kWorkerCount = 2
    };

    twfSetCase("testerserver packet worker Stop settles worker-affine state");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the packet worker-stop TesterServer fixture");

    tunnel_chain_t *chain        = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, kWorkerCount);
    line_t        **packet_lines = chain->packet_lines;

    testerserver_tstate_t *ts = tunnelGetState(tester);
    ts->packet_mode           = true;

    const uint32_t recycles_before = twfRecycleCount();
    for (wid_t wid = 0; wid < kWorkerCount; ++wid)
    {
        line_t *line = packet_lines[wid];

        const wid_t            previous_wid = tosSetCurrentWorker(wid);
        testerserver_lstate_t *ls           = lineGetState(line, tester);
        testerserverPreparePacketLine(ls);

        sbuf_t *retained = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
        sbufSetLength(retained, 1);
        bufferqueuePushBack(&ls->response_queue, retained);
        testerserverPreparePacketLine(ls);
        twfRequire(bufferqueueGetEntryCount(&ls->response_queue) == 1,
                   "late worker preparation overwrote a reply already queued by Init");

        testerserverTunnelOnWorkerStop(tester, wid, wwLifecycleProcessShutdown());

        twfRequireLineStateZeroed(line, tester, "packet worker Stop left TesterServer state behind");
        twfRequirePacketHold(line);

        /* Terminal scalar progress must be cleared even after pending work has settled. */
        ls->request_rx_index  = 11;
        ls->response_tx_index = 11;
        ls->response_ready    = true;
        ls->response_sent     = true;
        ls->response_to_next  = true;
        testerserverTunnelOnWorkerStop(tester, wid, wwLifecycleProcessShutdown());
        twfRequireLineStateZeroed(line, tester, "packet worker Stop left terminal TesterServer scalars behind");

        discard tosSetCurrentWorker(previous_wid);
    }

    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, kWorkerCount, "packet worker Stop did not recycle every retained buffer");
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();

    /* onDestroy runs after owner-worker drains and must not revisit their pools. */
    testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    tosWorkerEnvTeardown(&env);
}

static void residualPacketStateDestroyBody(void *argument)
{
    const bool terminal_scalars_only = (uintptr_t) argument != 0;

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the residual TesterServer fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the residual TesterServer chain");
    line_t *packet_lines[1]     = {twfLineCreate(tester->lstate_size)};
    chain->workers_count        = 1;
    chain->contains_packet_node = true;
    chain->finalized            = true;
    chain->packet_lines         = packet_lines;
    tester->chain               = chain;

    testerserver_tstate_t *ts = tunnelGetState(tester);
    ts->packet_mode           = true;
    testerserver_lstate_t *ls = lineGetState(packet_lines[0], tester);
    if (terminal_scalars_only)
    {
        ls->request_rx_index  = 11;
        ls->response_tx_index = 11;
        ls->response_ready    = true;
        ls->response_sent     = true;
        ls->response_to_next  = true;
    }
    else
    {
        testerserverPreparePacketLine(ls);
        bufferqueuePushBack(&ls->response_queue, bufferpoolGetSmallBuffer(lineGetBufferPool(packet_lines[0])));
    }

    testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsUndrainedFinalizedPacketState(void)
{
    twfSetCase("testerserver Destroy rejects undrained finalized packet state");
    tosResetProcessApi(true);
    tosRequireChildExit(
        "the undrained packet buffer state", residualPacketStateDestroyBody, NULL, kTosChildDirectAbort);
    tosRequireChildExit("terminal packet scalars after work settled",
                        residualPacketStateDestroyBody,
                        (void *) (uintptr_t) 1,
                        kTosChildDirectAbort);
    tosResetProcessApi(true);
}

typedef enum testerserver_finalized_geometry_case_e
{
    kTesterServerFinalizedGeometryMissingSlots,
    kTesterServerFinalizedGeometryMissingPacketSlot,
    kTesterServerFinalizedGeometryOutOfRangeWorker,
    kTesterServerFinalizedGeometryWrongCurrentWorker,
    kTesterServerFinalizedGeometryPacketModeWithoutPacketTopology,
    kTesterServerFinalizedGeometryDestroyMissingSlots,
    kTesterServerFinalizedGeometryDestroyMissingPacketSlot,
    kTesterServerFinalizedGeometryDestroyWrongPacketOwner,
    kTesterServerFinalizedGeometryDestroyPacketModeWithoutPacketTopology,
} testerserver_finalized_geometry_case_e;

static void finalizedPacketGeometryAbortBody(void *argument)
{
    const testerserver_finalized_geometry_case_e geometry =
        (testerserver_finalized_geometry_case_e) (uintptr_t) argument;

    enum
    {
        kWorkerCount = 2
    };

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the finalized-geometry TesterServer fixture");

    tunnel_chain_t *chain = memoryAllocateZero(sizeof(tunnel_chain_t) + kWorkerCount * sizeof(generic_pool_t *));
    twfRequire(chain != NULL, "failed to allocate the finalized-geometry TesterServer chain");
    line_t *packet_lines[kWorkerCount] = {0};
    chain->workers_count               = kWorkerCount;
    chain->contains_packet_node        = true;
    chain->finalized                   = true;
    chain->packet_lines                = packet_lines;
    tester->chain                      = chain;

    testerserver_tstate_t *ts = tunnelGetState(tester);
    ts->packet_mode           = true;

    switch (geometry)
    {
    case kTesterServerFinalizedGeometryMissingSlots:
        chain->packet_lines = NULL;
        testerserverTunnelOnWorkerStop(tester, 0, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryMissingPacketSlot:
        testerserverTunnelOnWorkerStop(tester, 0, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryOutOfRangeWorker:
        testerserverTunnelOnWorkerStop(tester, kWorkerCount, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryWrongCurrentWorker: {
        line_t *line    = twfLineCreate(tester->lstate_size);
        line->wid       = 1;
        packet_lines[1] = line;
        discard tosSetCurrentWorker(0);
        testerserverTunnelOnWorkerStop(tester, 1, wwLifecycleProcessShutdown());
        break;
    }
    case kTesterServerFinalizedGeometryPacketModeWithoutPacketTopology: {
        line_t *line                = twfLineCreate(tester->lstate_size);
        line->wid                   = 0;
        packet_lines[0]             = line;
        chain->contains_packet_node = false;
        testerserverTunnelOnWorkerStop(tester, 0, wwLifecycleProcessShutdown());
        break;
    }
    case kTesterServerFinalizedGeometryDestroyMissingSlots:
        chain->packet_lines = NULL;
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryDestroyMissingPacketSlot:
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryDestroyWrongPacketOwner: {
        line_t *line    = twfLineCreate(tester->lstate_size);
        line->wid       = 1;
        packet_lines[0] = line;
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    }
    case kTesterServerFinalizedGeometryDestroyPacketModeWithoutPacketTopology: {
        line_t *line                = twfLineCreate(tester->lstate_size);
        line->wid                   = 0;
        packet_lines[0]             = line;
        chain->contains_packet_node = false;
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    }
    }
}

static void caseFinalizedPacketGeometryAborts(void)
{
    twfSetCase("testerserver finalized packet geometry is release-fatal");
    tosResetProcessApi(true);

    tosRequireChildExit("missing finalized packet-line slots",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("a missing finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("an out-of-range finalized packet worker",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryOutOfRangeWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("a foreign worker Stop callback",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryWrongCurrentWorker,
                        kTosChildDirectAbort);
    tosRequireChildExit("packet mode with a stream-only topology",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryPacketModeWithoutPacketTopology,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing finalized packet-line slots",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryDestroyMissingSlots,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy missing a finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryDestroyMissingPacketSlot,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy with a wrong-owner finalized packet line",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryDestroyWrongPacketOwner,
                        kTosChildDirectAbort);
    tosRequireChildExit("Destroy packet mode with a stream-only topology",
                        finalizedPacketGeometryAbortBody,
                        (void *) (uintptr_t) kTesterServerFinalizedGeometryDestroyPacketModeWithoutPacketTopology,
                        kTosChildDirectAbort);

    tosResetProcessApi(true);
}

static void casePacketConsumerAffinity(bool enabled, bool downstream)
{
    twfSetCase("testerserver establishes optional packet consumer affinity");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);
    cJSON *settings = cJSON_Parse("{\"packet-mode\":true,\"chunk-count\":3,\"packet-ipv4\":{\"transport\":\"tcp\","
                                  "\"source-ip\":\"192.0.2.1\",\"dest-ip\":\"198.51.100.1\"}}");
    twfRequire(settings != NULL, "could not create packet affinity settings");
    cJSON_AddBoolToObject(cJSON_GetObjectItemCaseSensitive(settings, "packet-ipv4"), "worker-affine-flow", enabled);
    node_t    node   = {.node_settings_json = settings};
    tunnel_t *tester = testerserverTunnelCreate(&node);
    twfRequire(tester != NULL, "packet tester constructor failed");
    testerserver_tstate_t *ts = tunnelGetState(tester);
    twfRequire((ts->upstream_affinity != NULL) == enabled, "affinity configuration was ignored");
    node.type                    = (char *) "Tester";
    tunnel_chain_t *chain        = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, 2);
    line_t        **packet_lines = chain->packet_lines;
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        testerserver_lstate_t *ls = lineGetState(packet_lines[wid], tester);
        testerserverPreparePacketLine(ls);
        ls->packet_paused = true;
    }
    testWorkerBindWID(1);
    sbuf_t *packet = testerserverCreatePayload(
        tester, packet_lines[1], 0, 0, testerserverGetChunkSize(tester, 0), kTesterServerDirectionRequest);
    wid_t owner;
    twfRequire(deviceFlowAffineWID(sbufGetRawPtr(packet), sbufGetLength(packet), &owner),
               "test packet has no flow tuple");
    if (enabled)
        twfRequire(owner == 1, "worker-affine tuple does not identify its originating tester slot");
    const wid_t ingress = (wid_t) (1U - owner);
    testWorkerBindWID(ingress);
    if (downstream)
        tunnelDownstreamPayload(tester, packet_lines[ingress], packet);
    else
        tunnelUpstreamPayload(tester, packet_lines[ingress], packet);
    testerserver_lstate_t *incoming = lineGetState(packet_lines[ingress], tester);
    testerserver_lstate_t *selected = lineGetState(packet_lines[owner], tester);
    twfRequire(incoming->request_rx_index == (enabled ? 0 : 1), "unexpected progress on the arrival worker");
    tosPumpWorker(&env, owner);
    twfRequire(selected->request_rx_index == (enabled ? 1 : 0), "consumer selected the wrong worker slot");
    tosRequireNoProcessApiCall();
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        testerserverTunnelOnWorkerStop(tester, wid, wwLifecycleProcessShutdown());
    }
    testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelchainDestroy(chain);
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    tosWorkerEnvTeardown(&env);
}

int main(void)
{
    casePacketHeadPreparation(false);
    casePacketHeadPreparation(true);
    casePacketConsumerAffinity(true, false);
    casePacketConsumerAffinity(true, true);
    casePacketConsumerAffinity(false, false);
    casePacketConsumerAffinity(false, true);
    caseFirstTransportChunkVerifiesPayload();
    caseStatelessCorruptChecksumIsNotRepaired();
    caseIncompleteFinishDestroysLineState();
    casePacketRequestMismatch();
    caseStatelessPacketRequestMismatch();
    casePacketResponseScheduleRefusalKeepsStateForWorkerStop();
    casePacketFailureDuringResponse();
    caseBorrowedResponseScheduleRefusalFinishesOwner();
    caseBorrowedDelayedSplitRefusalFinishesOwner();
    caseDefaultStreamResponseTurns(false, false);
    caseDefaultStreamResponseTurns(true, false);
    caseDefaultStreamResponseTurns(true, true);
    caseBorrowedFinishOnFinalResponse();
    caseBorrowedSplitResumePreservesDelay(false);
    caseBorrowedSplitResumePreservesDelay(true);
    caseBorrowedSplitBurstAcrossYield();
    caseBorrowedDelayedSplitStopsAfterLocalFinish(false);
    caseBorrowedDelayedSplitStopsAfterLocalFinish(true);
    caseStreamRequestMismatch();
    casePartialRequestMismatch();
    caseRefusedHandoffAborts();
    casePayloadGeneratorInvariantAborts();
    casePacketLineDeathAborts();
    casePacketWorkerStopSettlesOwnerState();
    caseDestroyRejectsUndrainedFinalizedPacketState();
    caseFinalizedPacketGeometryAborts();

    printf("testerserver_orderly_shutdown_test: all cases passed\n");
    return 0;
}
