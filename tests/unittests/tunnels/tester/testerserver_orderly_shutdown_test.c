/*
 * Covers: testerserver orderly shutdown; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseIncompleteFinishDestroysLineState, casePacketRequestMismatch, caseStatelessPacketLimit,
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
#include "fixtures/worker_shutdown.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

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
    node_t           node;
    tunnel_t        *prev;
    tunnel_t        *tester;
    line_t          *line;
} testerserver_fixture_t;

static bool         refuse_next_line_task;
static bool         refuse_next_delayed_line_task;
static unsigned int line_task_submissions;
static unsigned int delayed_line_task_submissions;

line_task_submit_result_e __real_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);
line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel);

line_task_submit_result_e __wrap_lineScheduleDelayedTask(line_t *const line, LineTaskFnNoBuf task, uint32_t delay_ms,
                                                         tunnel_t *t, LineTaskCancelFn on_cancel)
{
    if (delay_ms)
        ++delayed_line_task_submissions;
    else
        ++line_task_submissions;

    bool *refuse = delay_ms ? &refuse_next_delayed_line_task : &refuse_next_line_task;
    if (! *refuse)
        return __real_lineScheduleDelayedTask(line, task, delay_ms, t, on_cancel);

    *refuse = false;
    lineRef(line);
    if (on_cancel != NULL)
        on_cancel(t, line, delay_ms ? kLineTaskCancelAdmissionClosed : kLineTaskCancelEnqueueFailure);
    lineUnref(line);
    return kLineTaskSubmitRejectedSettled;
}

static tunnel_t *createTester(node_t *node, bool packet_mode, bool stateless, unsigned chunks)
{
    *node = nodeTesterServerGet();
    twfRequire(node->flags == kNodeFlagChainEnd && node->layer_group_prev_node == kNodeLayerAnything &&
                   node->layer_group_next_node == kNodeLayerNone,
               "TesterServer must terminate the chain");
    cJSON *settings = cJSON_CreateObject();
    twfRequire(settings && cJSON_AddBoolToObject(settings, "packet-mode", packet_mode) &&
                   cJSON_AddBoolToObject(settings, "packet-stateless", stateless) &&
                   cJSON_AddNumberToObject(settings, "chunk-count", chunks),
               "invalid tester settings");
    node->node_settings_json = settings;
    tunnel_t *tester         = node->createHandle(node);
    twfRequire(tester != NULL, "could not create TesterServer");
    return tester;
}

static void fixtureSetup(testerserver_fixture_t *fixture, bool packet_mode, bool packet_stateless)
{
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    twfWorkerEnvSetupWithSmallBuffers(&fixture->env, kTestLargeBufferSize, kTestSmallBufferSize, 0);

    fixture->prev   = twfCreatePrevTunnel(&fixture->trace);
    fixture->tester = createTester(&fixture->node, packet_mode, packet_stateless, kTestChunkCount);
    tunnelBind(fixture->prev, fixture->tester);
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {fixture->prev, fixture->tester}, 2, packet_mode);
    fixture->line = packet_mode ? chain->packet_lines[0] : twfObservedLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
}

static void drainPacketWorker(tunnel_t *tester)
{
    worker_t *worker = getCurrentWorker();
    twfBeginWorkerQuiesce(worker);
    twfDrainWorkerDispatch(worker);
    tester->onWorkerStop(tester, worker->wid);
}

static void fixtureTeardown(testerserver_fixture_t *fixture)
{
    tunnel_chain_t *chain = fixture->tester->chain;
    if (chain->contains_packet_node)
        drainPacketWorker(fixture->tester);
    else
        twfReleaseObservedLine(fixture->line);
    twfChainDestroy(chain);
    tunnelDestroy(fixture->prev);
    fixture->tester->onDestroy(fixture->tester, wwLifecycleProcessShutdown());
    cJSON_Delete(fixture->node.node_settings_json);
    memoryFree(fixture->node.type);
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
    twfRequire(bufferqueueGetEntryCount(&ls->response_queue) == 0, "a failed verdict must not queue a response");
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

typedef struct packet_reply_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    node_t           node;
    tunnel_t        *prev, *tester;
    line_t          *line;
} packet_reply_fixture_t;

static void packetReplySetup(packet_reply_fixture_t *f, unsigned chunks, bool stateless)
{
    memoryZero(f, sizeof(*f));
    tosResetProcessApi(true);
    tosWorkerEnvSetup(&f->env, 1, kTestLargeBufferSize, kTestSmallBufferSize);
    f->tester = createTester(&f->node, true, stateless, chunks);
    f->prev   = twfCreatePrevTunnel(&f->trace);
    tunnelBind(f->prev, f->tester);
    tunnel_t       *path[] = {f->prev, f->tester};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    f->line                = tunnelchainGetWorkerPacketLine(chain, 0);
    tunnelNextUpstreamInit(f->prev, f->line);
    line_task_submissions = 0;
}

static void packetReplyTeardown(packet_reply_fixture_t *f)
{
    drainPacketWorker(f->tester);
    twfRequirePacketHold(f->line);
    twfRequireLineStateZeroed(f->line, f->tester, "packet replies survived worker Stop");
    twfRequireNoLeakedBuffers();
    tunnel_chain_t *chain = f->tester->chain;
    f->tester->onDestroy(f->tester, wwLifecycleProcessShutdown());
    tunnelDestroy(f->prev);
    tunnelchainDestroy(chain);
    cJSON_Delete(f->node.node_settings_json);
    memoryFree(f->node.type);
    tosWorkerEnvTeardown(&f->env);
}

static sbuf_t *packetRequest(packet_reply_fixture_t *f, uint8_t index)
{
    return testerserverCreatePayload(
        f->tester, f->line, index, 0, testerserverGetChunkSize(f->tester, index), kTesterServerDirectionRequest);
}

static void casePacketSubset(bool stateless)
{
    twfSetCase(stateless ? "stateless packet server accepts a missing prefix"
                         : "ordered packet server requires a prefix");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 2, stateless);
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 1));
    tosPumpWorker(&f.env, 0);
    if (stateless)
    {
        tosRequireNoProcessApiCall();
        twfRequireEqualU32(f.trace.prev_payload, 1, "wrong number of replies toward prev");
        twfRequireEqualU32(f.trace.prev_payload_bytes, testerserverGetChunkSize(f.tester, 1), "wrong response chunk");
    }
    else
    {
        tosRequireAcceptedRequest(1);
        twfRequireEqualU32(f.trace.prev_payload, 0, "ordered verifier accepted a missing prefix");
    }
    packetReplyTeardown(&f);
}

static void submitFlowMarker(packet_reply_fixture_t *f, uint8_t flow)
{
    // Chunk zero contains only the flow marker in plain packet mode.
    sbuf_t       *request = bufferpoolGetSmallBuffer(lineGetBufferPool(f->line));
    const uint8_t marker  = (uint8_t) (flow ^ 0x3CU);
    sbufAppendBytesInPlace(request, &marker, sizeof(marker));
    tunnelNextUpstreamPayload(f->prev, f->line, request);
}

static void caseStatelessPacketFlows(void)
{
    twfSetCase("stateless packet replies remain active after one complete table");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 1, true);
    uint8_t replies[2];
    f.trace.capture          = replies;
    f.trace.capture_capacity = sizeof(replies);
    for (uint8_t flow = 0; flow < 2; ++flow)
    {
        submitFlowMarker(&f, flow);
        tosPumpWorker(&f.env, 0);
        tosRequireNoProcessApiCall();
        twfRequireEqualU32(f.trace.prev_payload, flow + 1U, "missing reply after a complete stateless table");
        twfRequire(f.trace.capture_len == flow + 1U && replies[flow] == (uint8_t) (flow ^ 0xC3U),
                   "stateless reply used another flow's marker");
    }
    packetReplyTeardown(&f);
}

static input_result_t checkFlowReply(tunnel_t *prev, line_t *line, input_t *input)
{
    twf_trace_t *trace = twfTrace(prev);
    sbuf_t      *buf   = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == (uint8_t) (trace->prev_payload ^ 0xC3U),
               "Resume changed packet order or flow identity");
    ++trace->prev_payload;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void caseStatelessPacketLimit(bool overflow)
{
    twfSetCase(overflow ? "stateless reply overflow fails once and retains the packet line"
                        : "stateless reply capacity is available again after Resume");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 1, true);
    enum
    {
        kFlows = 254
    };
    testerserver_lstate_t *ls = lineGetState(f.line, f.tester);
    tunnelPacketNextUpstreamPause(f.prev, f.line);
    for (unsigned i = 0; i < kFlows; ++i)
        submitFlowMarker(&f, (uint8_t) i);
    tosRequireNoProcessApiCall();
    twfRequire(! line_task_submissions && bufferqueueGetEntryCount(&ls->response_queue) == kFlows,
               "paused server did not retain one reply per flow");
    if (overflow)
    {
        const uint32_t before = twfRecycleCount();
        tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 0));
        tosRequireAcceptedRequest(1);
        twfRequireEqualU32(twfRecycleCount() - before, 1, "overflow did not recycle the request exactly once");
        tunnelPacketNextUpstreamResume(f.prev, f.line);
        tosPumpWorker(&f.env, 0);
        twfRequire(ls->terminal_failure && ! line_task_submissions && ! f.trace.prev_payload &&
                       bufferqueueGetEntryCount(&ls->response_queue) == kFlows,
                   "overflow grew or restarted the reply queue");
        twfRequirePacketHold(f.line);
    }
    else
    {
        f.prev->fnPayloadD = checkFlowReply;
        tunnelPacketNextUpstreamResume(f.prev, f.line);
        tosPumpWorker(&f.env, 0);
        twfRequire(f.trace.prev_payload == kFlows && ! bufferqueueGetEntryCount(&ls->response_queue),
                   "Resume stranded a full reply queue");
        twfRequire(line_task_submissions > 1, "full queue monopolized one sender task");
        f.prev->fnPayloadD = twfPrevPayload;
        submitFlowMarker(&f, 0);
        tosPumpWorker(&f.env, 0);
        tosRequireNoProcessApiCall();
        twfRequireEqualU32(f.trace.prev_payload, kFlows + 1U, "drained capacity was lost");
    }
    packetReplyTeardown(&f);
}

static void caseRepeatedPacketInit(void)
{
    twfSetCase("a second packet Init preserves paused responses and request progress");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 2, false);
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 0));
    tunnelPacketNextUpstreamPause(f.prev, f.line);
    tunnelNextUpstreamInit(f.prev, f.line);
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 1));
    tosPumpWorker(&f.env, 0);
    twfRequireEqualU32(f.trace.prev_est, 2, "packet Init did not report readiness");
    twfRequireEqualU32(f.trace.prev_payload, 0, "packet Init cleared an earlier Pause");
    tunnelPacketNextUpstreamResume(f.prev, f.line);
    tosPumpWorker(&f.env, 0);
    twfRequireEqualU32(f.trace.prev_payload, 2, "packet Init lost a pending reply");
    tosRequireNoProcessApiCall();
    packetReplyTeardown(&f);
}

static input_result_t pauseOnFirstPacketReply(tunnel_t *prev, line_t *line, input_t *input)
{
    twfRecordPrevPayload(prev, line, inputTake(input));
    if (twfTrace(prev)->prev_payload == 1)
    {
        // Only the chain and the scheduled sender hold references during this inline reply.
        twfRequireEqualU32(twfLineRefCount(line), 2, "unexpected reference count during the first packet reply");
        tunnelPacketNextUpstreamPause(prev, line);
    }
    return kInputReady;
}

static void caseStopBeforePacketReplies(void)
{
    twfSetCase("worker Stop cancels a sender with pending replies");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 2, true);
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 0));
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 1));
    twfRequireEqualU32(line_task_submissions, 1, "expected one pending packet sender");
    packetReplyTeardown(&f);
    twfRequire(! f.trace.prev_payload && ! f.trace.next_payload, "shutdown delivered pending replies");
    tosRequireNoProcessApiCall();
}

static void casePacketPauseDuringReply(void)
{
    twfSetCase("a Pause returned by the first reply holds the next reply to that neighbor");
    packet_reply_fixture_t f;
    packetReplySetup(&f, 3, true);
    f.prev->fnPayloadD = pauseOnFirstPacketReply;
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 0));
    tunnelNextUpstreamPayload(f.prev, f.line, packetRequest(&f, 2));
    tosPumpWorker(&f.env, 0);
    twfRequireEqualU32(f.trace.prev_payload_bytes,
                       testerserverGetChunkSize(f.tester, 0),
                       "sender skipped the FIFO head or sent past a queued Pause");
    tunnelPacketNextUpstreamResume(f.prev, f.line);
    tosPumpWorker(&f.env, 0);
    twfRequireEqualU32(f.trace.prev_payload, 2, "Resume lost or repeated a held reply");
    twfRequireEqualU32(f.trace.prev_payload_bytes,
                       testerserverGetChunkSize(f.tester, 0) + testerserverGetChunkSize(f.tester, 2),
                       "Resume sent the wrong packet");
    tosRequireNoProcessApiCall();
    packetReplyTeardown(&f);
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
    tunnelNextUpstreamPayload(fixture.prev, fixture.line, late_request);
    twfRequireEqualU32(
        twfRecycleCount() - recycles_before, 1, "terminal packet verdict did not discard a later payload once");
    twfRequire(bufferqueueGetEntryCount(&ls->response_queue) == 1, "terminal packet verdict retained a later response");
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
    twfRequire(ls->terminal_failure && ! ls->response_send_scheduled, "packet sender kept its task after failure");
    twfRequireEqualU32(bufferqueueGetEntryCount(&ls->response_queue), 1, "missing unsent reply at worker Stop");
    twfRequire(lineIsAlive(line) && trace.prev_finish == 0, "verdict closed the worker packet line");
    drainPacketWorker(tester);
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

typedef enum
{
    kFinishNormally,
    kAbortBeforeShutdown,
    kAbortAfterSuccess
} stream_end_e;

static void abortAfterResponse(testerserver_borrowed_fixture_t *f, stream_end_e end)
{
    twfSetCase(end == kAbortAfterSuccess ? "TesterServer Abort preserves accepted success"
                                         : "TesterServer Abort before shutdown fails the exchange");
    worker_t *worker = &f->env.workers[0];
    condmutexInit(&worker->control_condition_mutex);
    condvarInit(&worker->control_condition);
    GSTATE.application_shutdown = applicationShutdownCreate();
    twfRequire(GSTATE.application_shutdown != NULL && applicationShutdownCommitRuntime(),
               "could not start the shutdown controller");
    if (end == kAbortAfterSuccess)
    {
        // A split carrier can be torn down before this worker reaches its loop checkpoint.
        twfRequire(applicationShutdownRequestTyped(0, kApplicationShutdownReasonProgrammatic) !=
                       kApplicationShutdownRequestUnavailable,
                   "could not accept the verified client's shutdown request");
    }
    twfRequire(! wloopIsQuiescing(worker->loop), "the owner has already reached its checkpoint");
    tunnelFailLine(f->owner, f->line);
    twfRequire(applicationShutdownWasRequested() &&
                   applicationShutdownGetExitCode() == (end == kAbortAfterSuccess ? 0 : 1),
               "Abort after submitting the response selected the wrong shutdown status");
    tosRequireNoProcessApiCall();
    twfRequire(! lineIsAlive(f->line) && ! f->trace.prev_finish, "Abort left the line alive or emitted Finish");
    twfRequireLineStateZeroed(f->line, f->tester, "Abort retained TesterServer sender state");
    applicationShutdownDestroy();
    GSTATE.application_shutdown = NULL;
    contvarDestroy(&worker->control_condition);
    condmutexDestroy(&worker->control_condition_mutex);
}

static void caseAbortBeforeResponse(void)
{
    twfSetCase("TesterServer Abort with a verified request and an unsent response fails the exchange");
    testerserver_borrowed_fixture_t f;
    borrowedFixtureSetup(&f, "{\"chunk-count\":1}");
    tunnelNextUpstreamInit(f.owner, f.line);
    submitRequestChunk(f.owner, f.tester, f.line, 0);
    tunnelFailLine(f.owner, f.line);
    tosRequireAcceptedRequest(1);
    tosPumpWorker(&f.env, 0);
    twfRequire(! f.trace.prev_payload && ! f.trace.prev_finish, "Abort retained ordinary output");
    twfRequireLineStateZeroed(f.line, f.tester, "Abort retained an unsent response");
    borrowedFixtureTeardown(&f);
}

static void caseDefaultStreamResponseTurns(bool blocked, stream_end_e end)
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
    twfRequire(ls->response_sent && ! ls->response_send_scheduled, "last response left a live sender");
    if (end != kFinishNormally)
    {
        abortAfterResponse(&f, end);
    }
    else
    {
        if (blocked)
        {
            twfReleasePayload(&gate);
            twfRequireEqualU32(f.trace.prev_payload, 2, "unblocking lost or duplicated a response buffer");
        }
        tunnelCloseFrom(f.owner, f.line);
        tosRequireNoProcessApiCall();
    }
    borrowedFixtureTeardown(&f);
    tunnelDestroy(relay);
}

static void caseZeroDelayResponseBursts(void)
{
    twfSetCase("TesterServer queues a full second burst at zero delay");
    testerserver_borrowed_fixture_t f;
    borrowedFixtureSetup(
        &f, "{\"chunk-count\":3,\"max-payload-size\":2,\"split-payload-burst\":2,\"split-payload-delay-ms\":0}");
    tunnelNextUpstreamInit(f.owner, f.line);
    for (uint8_t i = 0; i < 3; ++i)
        submitRequestChunk(f.owner, f.tester, f.line, i);

    // Chunks of 1, 2 and 4 bytes produce two bursts of two buffers each.
    testerserver_lstate_t *ls = lineGetState(f.line, f.tester);
    discard                wloopProcessEvents(f.env.loops[0], 0);
    twfRequire(f.trace.prev_payload == 2 && f.trace.prev_payload_bytes == 3 && ! twfComponentTimers(f.env.loops[0]),
               "first response burst did not yield without a timer");
    discard wloopProcessEvents(f.env.loops[0], 0);
    twfRequire(f.trace.prev_payload == 4 && f.trace.prev_payload_bytes == 7 && ls->response_sent &&
                   ! ls->response_send_scheduled,
               "second response burst did not finish in one turn");
    tunnelCloseFrom(f.owner, f.line);
    tosRequireNoProcessApiCall();
    borrowedFixtureTeardown(&f);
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

static void armPacketResponseDelivery(void *userdata)
{
    tunnel_t *tester = userdata;
    line_t   *line   = tunnelchainGetWorkerPacketLine(tester->chain, getCurrentWorkerWID());
    twfRequire(tunnelNotifyDelivery(tester, line, false, false), "failed to arm response delivery");
}

static void casePacketWorkerStopSettlesOwnerState(void)
{
    enum
    {
        kPendingWorkers = 2,
        kWorkerCount    = kPendingWorkers + 1
    };

    twfSetCase("testerserver packet worker Stop settles worker-affine state");
    tosResetProcessApi(true);

    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, kWorkerCount, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the packet worker-stop TesterServer fixture");
    tester->onProtocolProgress = testerserverPacketSettled;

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

        if (wid < kPendingWorkers)
        {
            sbuf_t *retained = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
            sbufSetLength(retained, 1);
            bufferqueuePushBack(&ls->response_queue, retained);
            ls->response_send_scheduled = true;
            // A control callback returns without serving the ready notification.
            wloopInvokeControlCallback(env.loops[wid], armPacketResponseDelivery, tester);
            twfRequire(tunnelNotifyPending(tester, line, false, kNotifyDelivery), "expected pending response delivery");
        }
        else
        {
            // Terminal scalar progress remains after all work has settled.
            ls->request_rx_index = 11;
            ls->packet_paused    = true;
        }
        twfBeginWorkerQuiesce(&env.workers[wid]);
        twfRequire(! tunnelNotifyPending(tester, line, false, kNotifyDelivery) &&
                       ls->response_send_scheduled == (wid < kPendingWorkers),
                   "quiescence retained or ran the response notification");
        discard tosSetCurrentWorker(previous_wid);
    }

    for (wid_t wid = 0; wid < kWorkerCount; ++wid)
    {
        const wid_t previous_wid = tosSetCurrentWorker(wid);
        twfDrainWorkerDispatch(&env.workers[wid]);
        testerserverTunnelOnWorkerStop(tester, wid);
        twfRequireLineStateZeroed(packet_lines[wid], tester, "packet worker Stop left TesterServer state behind");
        twfRequirePacketHold(packet_lines[wid]);
        discard tosSetCurrentWorker(previous_wid);
    }

    twfRequireEqualU32(twfRecycleCount() - recycles_before,
                       kPendingWorkers,
                       "packet worker Stop did not recycle every retained buffer");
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
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the residual TesterServer fixture");

    tunnel_chain_t        *chain = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, true, env.count);
    testerserver_tstate_t *ts    = tunnelGetState(tester);
    ts->packet_mode              = true;

    // Leave only the second worker's slot dirty and check it from the coordinator.
    const wid_t            previous = tosSetCurrentWorker(1);
    line_t                *packet   = tunnelchainGetWorkerPacketLine(chain, 1);
    testerserver_lstate_t *ls       = lineGetState(packet, tester);
    if (terminal_scalars_only)
    {
        ls->request_rx_index = 11;
        ls->packet_paused    = true;
    }
    else
    {
        bufferqueuePushBack(&ls->response_queue, bufferpoolGetSmallBuffer(lineGetBufferPool(packet)));
    }

    discard tosSetCurrentWorker(previous);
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
        kChainWorkers = 2
    };

    tos_worker_env_t env;
    // Keep an extra registered worker for the out-of-range slot case.
    tosWorkerEnvSetup(&env, kChainWorkers + 1, kTestLargeBufferSize, kTestSmallBufferSize);

    tunnel_t *tester = tunnelCreate(NULL, sizeof(testerserver_tstate_t), sizeof(testerserver_lstate_t));
    twfRequire(tester != NULL, "failed to create the finalized-geometry TesterServer fixture");

    // A valid stream-only chain isolates the tester's requirement for a packet line.
    const bool packet_chain = geometry != kTesterServerFinalizedGeometryPacketModeWithoutPacketTopology &&
                              geometry != kTesterServerFinalizedGeometryDestroyPacketModeWithoutPacketTopology;
    tunnel_chain_t        *chain = twfChainCreateForWorkers((tunnel_t *[]) {tester}, 1, packet_chain, kChainWorkers);
    testerserver_tstate_t *ts    = tunnelGetState(tester);
    ts->packet_mode              = true;

    switch (geometry)
    {
    case kTesterServerFinalizedGeometryMissingSlots:
        chain->packet_lines = NULL;
        testerserverTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterServerFinalizedGeometryMissingPacketSlot:
        chain->packet_lines[0] = NULL;
        testerserverTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterServerFinalizedGeometryOutOfRangeWorker:
        discard tosSetCurrentWorker(kChainWorkers);
        testerserverTunnelOnWorkerStop(tester, kChainWorkers);
        break;
    case kTesterServerFinalizedGeometryWrongCurrentWorker:
        testerserverTunnelOnWorkerStop(tester, 1);
        break;
    case kTesterServerFinalizedGeometryPacketModeWithoutPacketTopology:
        testerserverTunnelOnWorkerStop(tester, 0);
        break;
    case kTesterServerFinalizedGeometryDestroyMissingSlots:
        chain->packet_lines = NULL;
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryDestroyMissingPacketSlot:
        chain->packet_lines[1] = NULL;
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryDestroyWrongPacketOwner:
        chain->packet_lines[0] = chain->packet_lines[1];
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
    case kTesterServerFinalizedGeometryDestroyPacketModeWithoutPacketTopology:
        testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
        break;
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

static void casePacketConsumerAffinity(bool enabled)
{
    twfSetCase("testerserver establishes optional packet consumer affinity");
    tosResetProcessApi(true);
    tos_worker_env_t env;
    tosWorkerEnvSetup(&env, 2, kTestLargeBufferSize, kTestSmallBufferSize);
    cJSON *settings = cJSON_Parse("{\"packet-mode\":true,\"chunk-count\":3,\"packet-ipv4\":{\"transport\":\"tcp\","
                                  "\"source-ip\":\"192.0.2.1\",\"dest-ip\":\"198.51.100.1\"}}");
    twfRequire(settings != NULL, "could not create packet affinity settings");
    cJSON_AddBoolToObject(cJSON_GetObjectItemCaseSensitive(settings, "packet-ipv4"), "worker-affine-flow", enabled);
    node_t    node   = {.type = (char *) "TesterServer", .node_settings_json = settings};
    tunnel_t *tester = testerserverTunnelCreate(&node);
    twfRequire(tester != NULL, "packet tester constructor failed");
    testerserver_tstate_t *ts = tunnelGetState(tester);
    twfRequire((ts->upstream_affinity != NULL) == enabled, "affinity configuration was ignored");
    twf_trace_t trace  = {0};
    tunnel_t   *source = twfCreatePrevTunnel(&trace);
    tunnelBind(source, tester);
    tunnel_chain_t *chain        = twfChainCreateForWorkers((tunnel_t *[]) {source, tester}, 2, true, 2);
    line_t        **packet_lines = chain->packet_lines;
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        tunnelNextUpstreamInit(source, packet_lines[wid]);
        tunnelPacketNextUpstreamPause(source, packet_lines[wid]);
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
    tunnelNextUpstreamPayload(source, packet_lines[ingress], packet);
    testerserver_lstate_t *incoming = lineGetState(packet_lines[ingress], tester);
    twfRequire(incoming->request_rx_index == (enabled ? 0 : 1), "unexpected progress on the arrival worker");
    testWorkerBindWID(owner);
    tosPumpWorker(&env, owner);
    testerserver_lstate_t *selected = lineGetState(packet_lines[owner], tester);
    twfRequire(selected->request_rx_index == (enabled ? 1 : 0), "consumer selected the wrong worker slot");
    tosRequireNoProcessApiCall();
    for (wid_t wid = 0; wid < env.count; ++wid)
    {
        testWorkerBindWID(wid);
        twfBeginWorkerQuiesce(&env.workers[wid]);
    }
    for (wid_t wid = 0; wid < env.count; ++wid)
    {
        testWorkerBindWID(wid);
        twfDrainWorkerDispatch(&env.workers[wid]);
        testerserverTunnelOnWorkerStop(tester, wid);
    }
    testerserverTunnelDestroy(tester, wwLifecycleProcessShutdown());
    tunnelDestroy(source);
    tunnelchainDestroy(chain);
    cJSON_Delete(settings);
    twfRequireNoLeakedBuffers();
    tosWorkerEnvTeardown(&env);
}

int main(void)
{
    casePacketConsumerAffinity(true);
    casePacketConsumerAffinity(false);
    caseFirstTransportChunkVerifiesPayload();
    caseStatelessCorruptChecksumIsNotRepaired();
    caseIncompleteFinishDestroysLineState();
    casePacketRequestMismatch();
    caseStatelessPacketRequestMismatch();
    casePacketSubset(false);
    casePacketSubset(true);
    caseStatelessPacketFlows();
    caseStatelessPacketLimit(true);
    caseStatelessPacketLimit(false);
    caseRepeatedPacketInit();
    caseStopBeforePacketReplies();
    casePacketPauseDuringReply();
    casePacketResponseScheduleRefusalKeepsStateForWorkerStop();
    casePacketFailureDuringResponse();
    caseBorrowedResponseScheduleRefusalFinishesOwner();
    caseBorrowedDelayedSplitRefusalFinishesOwner();
    caseDefaultStreamResponseTurns(false, kFinishNormally);
    caseDefaultStreamResponseTurns(true, kFinishNormally);
    caseDefaultStreamResponseTurns(false, kAbortAfterSuccess);
    caseDefaultStreamResponseTurns(true, kAbortBeforeShutdown);
    caseZeroDelayResponseBursts();
    caseAbortBeforeResponse();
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
