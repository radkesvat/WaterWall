/*
 * SpeedLimit byte/order, private-pipe splitting, consumer pressure, combined source
 * holds, reentrant close/input and finite byte/charge admission.
 * Uses real worker-local pools and timers; callbacks are driven with a fixed
 * cached clock. No throughput claims. Both build variants compile the actual
 * tunnel and representation helpers, including WW_HAVE_SPLICE=0 fallback.
 * CTest: waterwall.speedlimit_splice_unit; waterwall.speedlimit_no_splice_unit
 */
#include "SpeedLimit/interface.h"
#include "SpeedLimit/structure.h"
#ifdef TEST_PACED_TEMPLATE
#include "Template/interface.h"
#endif
#ifdef TEST_PACED_UDP_OVER_TCP
#include "UdpOverTcpServer/interface.h"
#endif
#include "fixtures/controlled_clock.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"
#include "loggers/internal_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "tunnel_stream.h"
#include "wloop_internal.h"

#include <unistd.h>

enum
{
    kPadding         = 256,
    kQueuedInputs    = 1024,
    kTransferBytes   = 16U * 1024U * 1024U,
    kOversizedCharge = 32U * 1024U * 1024U
};

static twf_worker_env_t env;
static tunnel_chain_t  *chain;
static node_t           metadata;
static tunnel_t        *node, *prev, *next;
static line_t          *line;
static uint8_t          received[2 * kTunnelPayloadHandoffBytes + 32];
static size_t           received_length, materialized;
static unsigned         payloads, retries, finishes;
static bool upstream, measuring, expect_splice, expect_ordinary, pause_output, close_output, close_resume, inject_input;
static bool     inside_payload, nested_finish;
static unsigned final_writes;
static bool     probe_final_reentry, block_output, block_replay;
static size_t  bytes_at_finish;
static sbuf_t *expected_identity;
static bool    independent_sources;
static unsigned feedback_count;

static char admission_log[4096];
static void captureAdmissionLog(int level, const char *bytes, int length)
{
    discard      level;
    const size_t count = length > 0 ? min((size_t) length, sizeof(admission_log) - 1) : 0;
    memoryCopy(admission_log, bytes, count);
    admission_log[count] = '\0';
}

#if WW_HAVE_SPLICE
ssize_t __real_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes)
{
    ssize_t result = __real_read(fd, destination, bytes);
    if (measuring && result > 0)
        materialized += (size_t) result;
    return result;
}
#endif

static speedlimit_lstate_t *state(void)
{
    return lineGetState(line, node);
}

static size_t pendingBytes(void)
{
    return tunnelInputBytes(node, line, upstream);
}

static wtimer_t *timer(void)
{
    return upstream ? state()->up.pacing.timer : state()->down.pacing.timer;
}

static sbuf_t *ordinary(const void *data, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, length, kPadding);
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
}

#if WW_HAVE_SPLICE
static sbuf_t *pipeBytes(const void *data, uint32_t length, uint32_t prefix)
{
    sbuf_t *buf = independent_sources ? twfTrackAcquired(testSpliceSourceBuffer(kPadding, length - prefix))
                                      : bufferpoolGetSpliceBuffer(env.pool);
    twfRequire(buf != NULL && prefix <= length && prefix <= kPadding, "allocate private pipe input");
    uint32_t body = length - prefix;
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
               "populate private pipe input");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufShiftLeft(buf, prefix);
    memoryCopy(sbufGetMutablePtr(buf), data, prefix);
    return buf;
}
#endif

static sbuf_t *input(const void *data, uint32_t length, bool splice, uint32_t prefix)
{
#if WW_HAVE_SPLICE
    if (splice)
        return pipeBytes(data, length, prefix);
#else
    discard splice;
    discard prefix;
#endif
    return ordinary(data, length);
}

static void submit(sbuf_t *buf)
{
    if (upstream)
        tunnelUpstreamPayload(node, line, buf);
    else
        tunnelDownstreamPayload(node, line, buf);
}

static bool producerPaused(void)
{
    return tunnelConsumerPaused(upstream ? prev : next, line, upstream);
}

static void pauseConsumer(void)
{
    tunnelHoldPressure(upstream ? next : prev, line, upstream);
}

static void resumeConsumer(void)
{
    tunnelReleaseInput(upstream ? next : prev, line, upstream);
}

static void waitForRelease(void)
{
    twfRequire(tunnelProduce(upstream ? prev : next, line, upstream) == kTunnelFlowWaiting,
               "expected a parked producer");
}

static void finish(tunnel_t *t, line_t *l)
{
    bytes_at_finish = received_length;
    nested_finish   = inside_payload;
    ++finishes;
    discard t;
    twfRequire(lineIsAlive(l), "retired endpoint received Finish");
}

static void init(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == line, "SpeedLimit must forward Init on the original line");
}

static void resumeSource(tunnel_t *t, line_t *l)
{
    twfRequire(tunnelProduce(t, l, upstream) == kTunnelFlowProceed, "early producer retry");
    ++retries;
    if (close_resume)
        tunnelCloseFrom(t, l);
}

static input_result_t receive(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t    *buf      = inputTake(incoming);
    const bool previous = inside_payload;
    inside_payload      = true;
    if (! l->is_packet_line && lineTunnelIsAttached(l, node) && ! lineCanStartWork(l, node))
    {
        twfRequire(! tunnelInputHasItem(node, l, ! upstream) && ! lineInputCost(l, ! upstream).charge,
                   "output to the finished source survived into final handoff");
        twfRequire(state()->up.stopped && state()->down.stopped, "final handoff raced an active timer");
        ++final_writes;
        if (probe_final_reentry)
        {
            probe_final_reentry = false;
            const size_t before = lineRunnableEventCount(l);
            submit(ordinary("X", 1));
            twfRequire(lineRunnableEventCount(l) == before,
                       "new input entered the limiter after the producer edge sealed");
        }
    }
    twfRequire(t == (upstream ? next : prev), "limiter changed callback direction");
    twfRequire(! expected_identity || buf == expected_identity, "whole-buffer forwarding replaced input");
    if (expect_splice)
        twfRequire(sbufIsSplice(buf), "feasible split materialized the pipe body");
    if (expect_ordinary)
        twfRequire(! sbufIsSplice(buf), "pipe creation failure did not use ordinary fallback");
    twfRequire(sbufGetHeadroom(buf) >= 128, "split lost onward padding");
    twfRequire(sbufGetQueueCharge(buf) <= 2U * kTunnelPayloadHandoffBytes,
               "a short stream handoff retained oversized backing");
    uint32_t length = sbufGetLength(buf);
    twfRequire(length <= sizeof(received) - received_length, "capture overflow");
    bool saved = measuring;
    measuring  = false;
    sbufReadRangeToMemory(buf, received + received_length, length);
    measuring = saved;
    received_length += length;
    ++payloads;
    lineReuseBuffer(l, buf);
    if (inject_input)
    {
        inject_input = false;
        submit(input("B", 1, WW_HAVE_SPLICE, 0));
    }
    if (feedback_count != 0)
    {
        for (unsigned i = 0; i < feedback_count; ++i)
            tunnelDownstreamEst(prev, l);
        pauseConsumer();
        twfRequire(tunnelConsumerPaused(node, l, upstream), "consumer pressure was not visible immediately");
    }
    if (block_output || (block_replay && payloads == 2))
    {
        block_output = block_replay = false;
        if (upstream)
            tunnelHoldUpstreamInput(t, l);
        else
            tunnelHoldDownstreamInput(t, l);
    }
    if (pause_output)
        pauseConsumer();
    if (close_output)
        tunnelCloseFrom(t, l);
    inside_payload = previous;
    return kInputReady;
}

static void setupNodes(bool up, const char *work_mode, const char *limit_mode)
{
    // Let chain finalization account for real intermediate nodes, including
    // an ordinary-only Template between two splice-capable limiters.
    static node_t endpoint = {.type  = (char *) "LimiterEndpoint",
                              .flags = WW_HAVE_SPLICE ? kNodeFlagSupportsSplice : kNodeFlagNone};
    inside_payload = nested_finish                            = false;
    final_writes                                              = 0;
    feedback_count                                            = 0;
    bytes_at_finish                                           = 0;
    upstream                                                  = up;
    received_length = materialized = 0;
    payloads = retries = finishes = 0;
    measuring = expect_splice = expect_ordinary = pause_output = close_output = close_resume = inject_input = false;
    expected_identity                                                                                       = NULL;
    twfWorkerEnvSetup(&env, 8192, kPadding);
    metadata = nodeSpeedLimitGet();
    char settings[192];
    snprintf(settings,
             sizeof(settings),
             "{\"bytes-per-sec\":16777216,\"limit-mode\":\"%s\",\"work-mode\":\"%s\"}",
             limit_mode,
             work_mode);
    metadata.node_settings_json = cJSON_Parse(settings);
    node                        = metadata.createHandle(&metadata);
    prev                        = tunnelCreate(&endpoint, 0, 0);
    next                        = tunnelCreate(&endpoint, 0, 0);
    twfRequire(node && prev && next, "construct limiter fixture");
    prev->fnPayloadD = next->fnPayloadU = receive;
    next->fnInitU                       = init;
    prev->fnFinishD = next->fnFinishU = finish;
    prev->fnEstD                      = init;
    prev->onRetryUpstream = next->onRetryDownstream = resumeSource;
}

static void startPath(tunnel_t **path, uint16_t count, uint8_t source, uint8_t destination, bool packet)
{
    for (uint16_t i = 1; i < count; ++i)
        tunnelBind(path[i - 1], path[i]);
    chain = twfChainCreate(path, count, packet);
    line  = twfObservedLine(prev);
    if (source != 0)
        addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), source);
    if (destination != 0)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), destination);
    tunnelNextUpstreamInit(prev, line);
}

static void setupWithProtocols(bool up, const char *work_mode, const char *limit_mode, uint8_t source,
                               uint8_t destination, bool packet)
{
    setupNodes(up, work_mode, limit_mode);
    tunnel_t *path[] = {prev, node, next};
    startPath(path, ARRAY_SIZE(path), source, destination, packet);
}

static void setup(bool up, const char *work_mode, const char *limit_mode)
{
    setupWithProtocols(up, work_mode, limit_mode, 0, IP_PROTO_TCP, false);
}

static void tokens(uint32_t bytes)
{
    speedlimit_tstate_t *ts    = tunnelGetState(node);
    uint64_t             units = (uint64_t) bytes * kSpeedLimitUnitsPerByte;
    uint64_t             now   = wloopNowMonotonicMS(env.loop);
    state()->line_bucket  = (speedlimit_bucket_t) {.tokens_units = units, .last_refill_ms = now, .has_clock = true};
    ts->worker_buckets[0]      = state()->line_bucket;
    atomicStoreU64Relaxed(&ts->global_bucket.tokens_units, units);
    atomicStoreU64Relaxed(&ts->global_bucket.last_refill_ms, now);
}

static void tick(void)
{
    wtimer_t *pending = timer();
    twfRequire(pending != NULL, "missing drain timer");
    wtimerTestDispatchOneShot(pending);
}

static void releasePath(void)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(prev, line);
    twfRequireLineStateZeroed(line, node, "limiter retained queues/timers after Finish");
    twfRequire(twfLineRefCount(line) == 1, "limiter leaked a line reference");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
}

static void destroyNodes(void)
{
    tunnelDestroy(node);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    cJSON_Delete(metadata.node_settings_json);
    memoryFree(metadata.type);
    twfWorkerEnvTeardown(&env);
}

static void teardown(void)
{
    releasePath();
    destroyNodes();
}

static void testExpiredTimer(bool up)
{
    twfSetCase("SpeedLimit timer reaches the line deadline before the idle sweep");
    twfSetTimeMS(twfRealTimeMS());
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    tunnelCloseFrom(up ? prev : next, line);
    twfRequire(lineHasCloseDeadline(line) && lineCanStartWork(line, node) && timer() &&
                   tunnelReceiverPayloadPending(node, line, up),
               "expected Finish behind blocked limiter input");

    /* With no credit this wake would just rearm, without a dispatch
     * submission to notice that the closing deadline has passed. */
    twfSetTimeMS(twfCloseDeadlineMS(line));
    tick();
    twfRequire(line->aborting && ! lineIsAlive(line) && ! payloads && ! finishes,
               "expired pacing wake retained the line or delivered output");
    teardown();
    twfSetTimeMS(0);
}

static void finishSealedUpload(uint64_t now, const char *expected)
{
    tokens(2);
    resumeConsumer();
    for (unsigned ms = 1; ms < kSpeedLimitDefaultTickMs / 2 && lineIsAlive(line); ++ms)
    {
        twfSetTimeMS(now + ms);
        discard wloopProcessEvents(env.loop, 0);
    }
    const size_t bytes = strlen(expected);
    twfRequire(! lineIsAlive(line) && ! line->aborting && finishes == 1 && bytes_at_finish == bytes &&
                   received_length == bytes && memoryEqual(received, expected, bytes),
               "a sealed reply prevented ordered delivery or Finish");
    teardown();
    twfSetTimeMS(0);
}

static void testSealedReply(bool up, bool held)
{
    twfSetCase("SpeedLimit releases a reply producer before the next refill");
    const uint32_t close_ms = kSpeedLimitDefaultTickMs / 2;
    const uint64_t now      = twfRealTimeMS();
    twfSetTimeMS(now);
    setup(up, "pause", "per-line");
    tokens(0);
    tunnel_t         *consumer = up ? next : prev;
    traffic_shaper_t *reply    = up ? &state()->down : &state()->up;
    tunnelHoldInput(consumer, line, up);
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    twfRequire(tunnelReceiverPayloadPending(node, line, up) && producerPaused(), "second write did not park");

    // The consumer needs its reply path released before it can accept A and B.
    if (held)
    {
        discard tunnelSubmitPayload(consumer, line, ! up, ordinary("R", 1), NULL, NULL);
        twfRequire(reply->pacing.timer && reply->pacing.timer->next_timeout > (now + close_ms) * 1000 &&
                       producerPaused() && tunnelConsumerPaused(consumer, line, ! up),
                   "the live reply did not hold its producer past the close deadline");
    }
    const uint32_t timeout       = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = close_ms;
    tunnelCloseFrom(up ? prev : next, line);
    GSTATE.line_close_timeout_ms = timeout;
    if (! held)
        discard tunnelSubmitPayload(consumer, line, ! up, ordinary("R", 1), NULL, NULL);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(lineCanStartWork(line, node) && ! tunnelWakePending(&reply->pacing) &&
                   ! lineInputCost(line, ! up).charge && ! tunnelConsumerPaused(consumer, line, ! up),
               "a sealed reply retained its charge or kept its producer paused");
    twfRequire(! received_length && ! finishes && tunnelReceiverPayloadPending(node, line, up),
               "discarding the reply released the independent upload hold");

    finishSealedUpload(now, "AB");
}

static void testSealedReplyAtYield(bool up)
{
    twfSetCase("releasing a hold across a yield cannot restart a sealed reply timer");
    const uint64_t now = twfRealTimeMS();
    twfSetTimeMS(now);
    setup(up, "pause", "per-line");
    tunnel_t         *consumer = up ? next : prev;
    traffic_shaper_t *reply    = up ? &state()->down : &state()->up;
    tunnelHoldPressure(up ? prev : next, line, ! up);
    discard tunnelSubmitPayload(consumer, line, ! up, ordinary("R", 1), NULL, NULL);
    discard tunnelSubmitPayload(consumer, line, ! up, ordinary("r", 1), NULL, NULL);

    // Exhaust the worker turn before the reader seals its edge.
    tokens(1);
    feedback_count = kTunnelDispatchQuantum + 1;
    submit(ordinary("Z", 1));
    feedback_count = 0;
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    tunnelCloseFrom(up ? prev : next, line);
    twfRequire(! tunnelConsumerPaused(node, line, ! up) && ! tunnelInputHasItem(node, line, ! up),
               "a sealed reader retained pressure or credit");
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! tunnelWakePending(&reply->pacing) && ! tunnelInputHeld(node, line, ! up) &&
                   ! tunnelInputReleasing(node, line, ! up) && ! tunnelConsumerPaused(consumer, line, ! up) &&
                   received_length == 1,
               "withdrawal rearmed a sealed writer or failed to release its producer");
    finishSealedUpload(now, "ZAB");
}

static void testSerialLimiters(bool up, bool late, node_t *relay_node)
{
    twfSetCase(late ? "a late reply cannot pause a second limiter after the reader leaves"
                    : "a second limiter releases a retained reply when the reader leaves");
    const uint64_t now = twfRealTimeMS();
    twfSetTimeMS(now);
    setupNodes(up, "pause", "per-line");
    node_t slow_node = nodeSpeedLimitGet();
    slow_node.node_settings_json =
        cJSON_Parse("{\"bytes-per-sec\":2,\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
    tunnel_t *slow = speedlimitTunnelCreate(&slow_node);
    twfRequire(slow != NULL, "construct second limiter");
    tunnel_t *first  = up ? node : slow;
    tunnel_t *second = up ? slow : node;
    tunnel_t *relay  = NULL;
    if (relay_node)
    {
        relay = relay_node->createHandle(relay_node);
        twfRequire(relay != NULL, "construct relay between limiters");
        tunnel_t *path[] = {prev, first, relay, second, next};
        startPath(path, ARRAY_SIZE(path), 0, IP_PROTO_TCP, false);
    }
    else
    {
        tunnel_t *path[] = {prev, first, second, next};
        startPath(path, ARRAY_SIZE(path), 0, IP_PROTO_TCP, false);
    }

    // Both endpoints are paused. A and B have already entered the line.
    // The consumer needs its read side back before it can accept them.
    tunnel_t *source   = up ? prev : next;
    tunnel_t *consumer = up ? next : prev;
    tunnelHoldInput(source, line, ! up);
    tunnelHoldInput(consumer, line, up);
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    twfRequire(producerPaused() && tunnelConsumerPaused(consumer, line, ! up) &&
                   tunnelReceiverPayloadPending(node, line, up),
               "expected the second write behind the first limiter's gate");

    if (! late)
        discard tunnelSubmitPayload(consumer, line, ! up, ordinary("RRR", 3), NULL, NULL);
    tunnelCloseFrom(source, line);
    if (late)
        discard tunnelSubmitPayload(consumer, line, ! up, ordinary("RRR", 3), NULL, NULL);
    discard wloopProcessEvents(env.loop, 0);
    // The return edge of the slow limiter is still connected. The reply
    // cannot reach a reader, so leave both bytes of credit for the upload.
    twfRequire(! tunnelOutputSealed(slow, line, ! up) && tunnelOutputSealed(node, line, ! up) &&
                   ! tunnelConsumerPaused(consumer, line, ! up) && tunnelConsumerPaused(node, line, up) &&
                   ! received_length && ! finishes,
               "an obsolete reply kept the consumer paused or cleared the independent upload hold");
    resumeConsumer();
    for (unsigned ms = 1; ms < kSpeedLimitDefaultTickMs && lineIsAlive(line); ++ms)
    {
        twfSetTimeMS(now + ms);
        discard wloopProcessEvents(env.loop, 0);
    }
    twfRequire(! lineIsAlive(line) && ! line->aborting && finishes == 1 && bytes_at_finish == 2 &&
                   received_length == 2 && memoryEqual(received, "AB", 2),
               "serial limiters did not drain both writes before the next refill");
    releasePath();
    if (relay)
        relay->onDestroy(relay, wwLifecycleStartupRollback());
    tunnelDestroy(slow);
    cJSON_Delete(slow_node.node_settings_json);
    memoryFree(slow_node.type);
    destroyNodes();
    twfSetTimeMS(0);
}

static void testPausedTimer(bool up)
{
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("ABCDEFGH", 8));
    pauseConsumer();
    tokens(8);
    tick();
    twfRequire(payloads == 0 && pendingBytes() == 8, "paused timer sent queued bytes to its consumer");
    twfRequire(timer() == NULL && producerPaused(), "paused backlog kept polling or released source");
    tokens(0);
    waitForRelease();
    close_resume = true;
    resumeConsumer();
    close_resume = false;
    twfRequire(lineIsAlive(line), "consumer release reached a source still held by its local backlog");
    twfRequire(producerPaused() && ! retries, "consumer release transiently released a locally held source");
    tokens(8);
    pause_output = true;
    tick();
    twfRequire(received_length == 8 && memoryCompare(received, "ABCDEFGH", 8) == 0, "retry lost queued bytes");
    twfRequire(! timer() && producerPaused(), "final handoff polled or ignored renewed consumer hold");
    resumeConsumer();
    twfRequire(retries == 1 && ! producerPaused(), "source did not resume when both holds cleared");
    resumeConsumer();
    twfRequire(retries == 1, "duplicate release emitted another source notification");
    teardown();
}

static void testSplit(bool up, bool splice, uint32_t prefix, const char *mode)
{
    setup(up, "pause", mode);
    tokens(0);
    submit(input("ABCDEFGH", 8, splice, prefix));
    inject_input = pause_output = true;
    // A grant containing only resident prefix bytes can stay ordinary.
    expect_splice               = splice && prefix < 2;
    measuring                   = true;
    tokens(2);
    tick();
    twfRequire(received_length == 2 && pendingBytes() == 6 && tunnelReceiverPayloadPending(node, line, up),
               "split/reentry did not keep nested input behind the retained remainder");
    twfRequire(materialized == 0, "feasible split read pipe bytes into userspace");
    expect_splice = splice;
    tokens(32);
    tick();
    twfRequire(received_length == 2, "timer sent remainder after a renewed hold");
    pause_output = false;
    resumeConsumer();
    twfRequire(! timer() && received_length == 9 && memoryCompare(received, "ABCDEFGHB", 9) == 0,
               "nested input overtook the older private-pipe remainder");
    twfRequire(materialized == 0, "opaque remainder was materialized");
    twfRequire(! producerPaused(), "split backlog failed to release its source");
    teardown();
}

static void testFallback(bool up)
{
#if WW_HAVE_SPLICE
    setup(up, "pause", "per-line");
    tokens(0);
    uint8_t bytes[4096];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t) i;
    submit(pipeBytes(bytes, sizeof(bytes), 7));
    test_splice_inventory_hold_t held = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
    expect_ordinary = measuring = true;
    tokens(2048);
    tick();
    twfRequire(materialized == 2048 - 7, "ordinary fallback did not consume the exact granted pipe range");
    testSpliceInventoryReleaseHeld(&held);
    expect_ordinary = false;
    tokens(2048);
    tick();
    twfRequire(received_length == sizeof(bytes) && memoryCompare(received, bytes, sizeof(bytes)) == 0,
               "fallback input bytes changed");
    teardown();
#else
    discard up;
#endif
}

static void testSplitCost(bool up, bool splice, bool overflow)
{
    twfSetCase("a split checks WW working storage before claiming shared credit");
    setup(up, "pause", "all-lines");
    tokens(0);
    uint8_t bytes[4096];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t) i;
    sbuf_t *source = input(bytes, sizeof(bytes), splice, 7);
    submit(source);
    const buffer_budget_cost_t initial = lineInputCost(line, up);
    size_t                     capacity, extra;
    twfRequire(initial.bytes == sizeof(bytes) && initial.charge > tunnelInputSegmentSize() &&
                   sbufTryComputeCapacity(2048, bufferpoolGetLargeBufferPadding(env.pool), &capacity) &&
                   sbufTryComputeQueueCharge(capacity, &extra),
               "query partial-output fallback geometry");
    // Reserve room for one ordinary fallback. A simultaneous pipe wrapper
    // cannot fit. One byte less must leave the entire grant unspent.
    twfRequire(lineTryRebindBudget(prev, line, up, NULL, initial.charge + extra - overflow),
               "set the exact split ceiling");
    admission_log[0] = '\0';
    expect_ordinary = measuring = true;
    tokens(2048);
    tick();
    if (overflow)
    {
        speedlimit_tstate_t *settings = tunnelGetState(node);
        twfRequire(! lineIsAlive(line) && line->aborting && ! lineInputCost(line, up).charge && ! payloads &&
                       ! materialized &&
                       atomicLoadU64Relaxed(&settings->global_bucket.tokens_units) == 2048U * kSpeedLimitUnitsPerByte,
                   "a refused split advanced the source or spent shared credit");
        teardown();
        return;
    }
    twfRequire(lineIsAlive(line) && received_length == 2048 && payloads == 1 && pendingBytes() == 2048,
               "the exact fallback charge did not allow partial progress");
    twfRequire(materialized == (splice ? 2048U - 7 : 0), "ordinary fallback read outside the granted pipe range");
    twfRequire(strstr(admission_log, "TrafficShaper: refusing") == NULL,
               "successful ordinary fallback was incorrectly reported as an input refusal");
    const buffer_budget_cost_t remaining = lineInputCost(line, up);
    twfRequire(remaining.bytes == 2048 && remaining.charge <= initial.charge &&
                   (! splice || remaining.charge == initial.charge - (2048 - 7)),
               "split left a temporary reservation or a stale pipe charge");
    expect_ordinary = false;
    tokens(2048);
    tick();
    twfRequire(received_length == sizeof(bytes) && memoryCompare(received, bytes, sizeof(bytes)) == 0 &&
                   ! lineInputCost(line, up).bytes && ! lineInputCost(line, up).charge,
               "final split lost data or leaked WW storage");
    teardown();
}

static void testForwardAndDrop(bool up, bool splice)
{
    setup(up, "drop", "per-line");
    sbuf_t *buf       = input("whole", 5, splice, 1);
    expected_identity = buf;
    tokens(5);
    submit(buf);
    twfRequire(payloads == 1 && received_length == 5, "drop mode failed whole-buffer grant");
    expected_identity = NULL;
    submit(input("discard", 7, splice, 0));
    twfRequire(payloads == 1 && timer() == NULL && ! producerPaused(), "drop mode queued or emitted ungranted data");
    teardown();
    setup(up, "pause", "per-line");
    buf               = input("whole", 5, splice, 1);
    expected_identity = buf;
    tokens(5);
    submit(buf);
    twfRequire(payloads == 1 && timer() == NULL, "direct forwarding needlessly queued input");
    teardown();
}

static void testClose(bool up, bool from_resume)
{
    setup(up, "pause", "per-line");
    if (from_resume)
    {
        pauseConsumer();
        waitForRelease();
        close_resume = true;
        resumeConsumer();
    }
    else
    {
        tokens(0);
        submit(input("closing", 7, WW_HAVE_SPLICE, 1));
        tokens(2);
        close_output = true;
        tick();
    }
    twfRequire(! lineIsAlive(line), "reentrant close left borrowed connection alive");
    teardown();
}

static void testRetention(bool up)
{
    twfSetCase("one byte backed by 32 MiB fits after compaction and remains ordered");
    setup(up, "pause", "per-line");
    tokens(0);
    const size_t capacity = kOversizedCharge - sizeof(sbuf_t) - kSbufAllocationAlignment - kPadding;
    sbuf_t      *buf      = bufferpoolGetBestFit(env.pool, capacity, kPadding);
    twfRequire(sbufGetQueueCharge(buf) == kOversizedCharge, "construct exact oversized capacity charge");
    sbufAppendBytesInPlace(buf, "A", 1);
    // Source compaction happens before a queued handoff needs to retain it.
    sbuf_t *piece = tunnelTakeStreamPiece(line, &buf);
    twfRequire(! buf && sbufGetQueueCharge(piece) < kTunnelPayloadHandoffBytes, "producer did not compact its input");
    submit(piece);
    const buffer_budget_cost_t retained = lineInputCost(line, up);
    twfRequire(lineIsAlive(line) && pendingBytes() == 1 && retained.bytes == 1 &&
                   retained.charge > tunnelInputSegmentSize() && retained.charge < kTunnelPayloadHandoffBytes,
               "limiter retained oversized backing storage");
    sbuf_t      *second = ordinary("B", 1);
    const size_t exact  = retained.charge + tunnelQueuedEventSize() + sbufGetQueueCharge(second);
    twfRequire(lineTryRebindBudget(prev, line, up, NULL, exact), "set exact retained plus queued allowance");
    submit(second);
    twfRequire(lineIsAlive(line) && pendingBytes() == 1 && lineQueuedPayloadCount(line, up) == 1 &&
                   lineInputCost(line, up).charge == exact,
               "failed to admit an exact fit");
    tokens(2);
    tick();
    twfRequire(received_length == 2 && memoryEqual(received, "AB", 2) && ! lineInputCost(line, up).charge,
               "exact-fit input was not delivered once in order");
    teardown();

    twfSetCase("a failed handoff behind retained data releases WW storage on Abort");
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("A", 1));
    second              = ordinary("B", 1);
    const size_t needed = lineInputCost(line, up).charge + tunnelQueuedEventSize() + sbufGetQueueCharge(second);
    twfRequire(lineTryRebindBudget(prev, line, up, NULL, needed - 1), "set retained plus queued overflow case");
    submit(second);
    twfRequire(! lineIsAlive(line) && line->aborting && ! finishes && ! payloads && ! lineInputCost(line, up).charge &&
                   ! lineQueuedPayloadCount(line, up),
               "overflow did not abort and settle retained and queued data");
    teardown();
}

static uint64_t burst_start_ms;

static input_result_t receiveEmptyBurst(tunnel_t *t, line_t *l, input_t *incoming)
{
    twfRequire(t == (upstream ? next : prev) && l == line && inputLength(incoming) == 0 &&
                   inputTimeMS(incoming) == burst_start_ms + payloads,
               "queued empty arrival lost its direction, order or timestamp");
    ++payloads;
    inputDrop(incoming);
    return kInputReady;
}

static void initDuringBurst(tunnel_t *t, line_t *l)
{
    twfRequire(t == next && l != line && payloads && payloads <= kQueuedInputs,
               "independent Init did not progress during a dispatch yield");
}

static void testManyBuffersWithinCharge(bool up, bool splice, bool cancel)
{
    twfSetCase(cancel ? "cancel a charged burst of empty inputs"
                      : "replay empty arrivals in order across worker turns");
    burst_start_ms = twfRealTimeMS();
    twfSetTimeMS(burst_start_ms);
    setup(up, "pause", "per-line");
    next->fnPayloadU = prev->fnPayloadD = receiveEmptyBurst;
    pauseConsumer();
    tokens(0);
    independent_sources = splice;
    size_t charge       = 0;
    for (unsigned i = 0; i <= kQueuedInputs; ++i)
    {
        twfSetTimeMS(burst_start_ms + i);
        sbuf_t *buf = input("", 0, splice, 0);
        charge += sbufGetQueueCharge(buf);
        submit(buf);
    }
    twfRequire(lineIsAlive(line) && tunnelInputHasItem(node, line, up) && pendingBytes() == 0 &&
                   lineQueuedPayloadCount(line, up) == kQueuedInputs &&
                   lineInputCost(line, up).charge ==
                       charge + tunnelInputSegmentSize() + kQueuedInputs * tunnelQueuedEventSize(),
               "lost a charged empty buffer while the first input held the gate");
    independent_sources = false;
    if (cancel)
    {
        tunnelFailLine(node, line);
        twfRequire(! lineIsAlive(line) && ! payloads && ! finishes, "canceled burst escaped to a receiver");
    }
    else
    {
        resumeConsumer();
        twfRequire(producerPaused() && wloopDeferPending(&env.worker.dispatch.wake),
                   "the burst bypassed the worker quantum or released its producer early");
        line_t *sibling = twfObservedLine(prev);
        next->fnInitU   = initDuringBurst;
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(sibling), IP_PROTO_TCP);
        tunnelNextUpstreamInit(prev, sibling);
        twfRequire(lineCanStartWork(sibling, next), "an unrelated idle line stalled behind replay");
        tunnelCloseFrom(prev, sibling);
        twfReleaseObservedLine(sibling);
        for (unsigned turn = 0; producerPaused() && turn < 32; ++turn)
            discard wloopProcessEvents(env.loop, 0);
        twfRequire(payloads == kQueuedInputs + 1 && ! producerPaused() && ! timer(),
                   "the queued empty burst stalled or replayed an arrival twice");
    }
    twfRequire(! lineInputCost(line, up).charge, "empty burst retained charged input");
    teardown();
    twfSetTimeMS(0);
}

static void testEmpty(void)
{
    setup(true, "pause", "per-line");
    tokens(0);
    submit(ordinary("A", 1));
    submit(input("", 0, WW_HAVE_SPLICE, 0));
    tokens(1);
    tick();
    twfRequire(! timer() && payloads == 2 && received_length == 1 && ! producerPaused(),
               "empty queued payload stalled the source");
    teardown();
}

static void queueHandoff(void *context)
{
    submit(context);
}

static void testGrantCharge(bool up)
{
    twfSetCase("a queued limiter grant needs space alongside its buffer and delivery record");
    setup(up, "pause", "per-worker");
    tokens(4);
    sbuf_t      *buf  = ordinary("abcd", 4);
    const size_t bare = sbufGetQueueCharge(buf) + tunnelQueuedEventSize();
    twfRequire(lineTryRebindBudget(prev, line, up, NULL, bare), "set buffer and record ceiling");
    twfSubmitWhileBusy(NULL, up ? next : prev, line, up, queueHandoff, buf);
    const speedlimit_tstate_t *settings = tunnelGetState(node);
    twfRequire(line->aborting && ! lineIsAlive(line) && ! payloads && ! lineInputCost(line, up).charge &&
                   settings->worker_buckets[0].tokens_units == 4 * kSpeedLimitUnitsPerByte,
               "an unfunded grant reached the receiver or lost shared credit");
    teardown();
}

static void testEmptyHandoff(bool up)
{
    twfSetCase("an empty delivery parks once and an empty retry cannot send it again");
    setup(up, "pause", "per-line");
    twf_payload_gate_t gate = {0};
    tokens(4);
    twfSubmitWhileBusy(&gate, up ? next : prev, line, up, queueHandoff, ordinary("", 0));
    submit(ordinary("abcd", 4));
    twfRequire(! payloads && ! timer() && producerPaused() && ! tunnelInputHasItem(node, line, up) &&
                   tunnelRetryPending(node, line, up) && lineQueuedPayloadCount(line, up) == 2,
               "empty handoff lost the hold or exposed a later delivery");
    twfReleasePayload(&gate);
    twfRequire(payloads == 2 && received_length == 4 && memoryEqual(received, "abcd", 4) && ! producerPaused() &&
                   ! timer() && ! lineInputCost(line, up).charge && ! speedlimitPeekAvailableUnits(node, line),
               "empty handoff consumed credit, replayed or lost the following delivery");
    teardown();
}

static wtimer_t *refused_reset;
static bool      reject_reset;
bool             __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool             __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool             __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    if (timer != refused_reset)
        return __real_wtimerReset(timer, timeout_ms);
    refused_reset = NULL;
    return false;
}

/* A second worker may consume shared credit after preview, forcing the
 * timer reserved for the next slice to be reset for a later credit tick. */
static traffic_shaper_commit_t loseCredit(void *context, size_t bytes, bool queued, bool remaining)
{
    twfRequire(queued && remaining && bytes == 1 && timer(), "missing reserved continuation");
    twfRequire(speedlimitGrantBytes(node, line, bytes, false) == bytes, "competing grant did not spend the preview");
    if (reject_reset)
        refused_reset = timer();
    return speedlimitShaperOps.commit(context, bytes, queued, remaining);
}

static void testLostCredit(bool up, bool splice, bool refuse)
{
    twfSetCase("a competing grant after preview leaves the cursor and later deliveries intact");
    twfSetTimeMS(twfRealTimeMS());
    setup(up, "pause", "all-lines");
    tokens(0);
    submit(input("AB", 2, splice, 0));
    submit(ordinary("C", 1));
    twfRequire(timer() != NULL, "initial drain timer was not armed");
    const buffer_budget_cost_t before = lineInputCost(line, up);
    traffic_shaper_t          *shaper = up ? &state()->up : &state()->down;
    traffic_shaper_ops_t       ops    = *shaper->ops;
    ops.commit                        = loseCredit;
    shaper->ops                       = &ops;
    reject_reset                      = refuse;
    measuring                         = true;
    tokens(1);
    tick();
    twfRequire(! payloads && ! materialized && ! finishes, "a lost grant consumed or forwarded bytes");
    if (refuse)
    {
        twfRequire(! refused_reset && ! lineIsAlive(line) && line->aborting && ! lineInputCost(line, up).charge,
                   "refused timer reset retained the line instead of closing without output");
        twfRequireLineStateZeroed(line, node, "refused timer reset retained queues or timers");
    }
    else
    {
        twfRequire(lineIsAlive(line) && timer() && producerPaused() && pendingBytes() == 2 &&
                       lineQueuedPayloadCount(line, up) == 1 && lineInputCost(line, up).charge == before.charge &&
                       ! speedlimitPeekAvailableUnits(node, line),
                   "lost credit advanced the cursor, leaked split storage or lost its retry");
        shaper->ops = &speedlimitShaperOps;
        tokens(3);
        tick();
        twfRequire(payloads == 2 && received_length == 3 && memoryEqual(received, "ABC", 3) && ! timer() &&
                       ! producerPaused() && ! speedlimitPeekAvailableUnits(node, line) &&
                       ! lineInputCost(line, up).charge,
                   "retry reordered input, charged twice or retained a hold");
    }
    teardown();
    twfSetTimeMS(0);
}

static void testRetryRounding(void)
{
    setup(true, "pause", "per-line");
    speedlimit_tstate_t *ts   = tunnelGetState(node);
    ts->bytes_per_sec         = 1;
    ts->bucket_capacity_units = kSpeedLimitUnitsPerByte;
    ts->recharge_interval_ms  = 997;
    ts->refill_units_per_step = 997;
    tokens(0);
    twfRequire(speedlimitGetRetryDelayMs(node, line, 1) == 1994, "retry lost a partial recharge step");
    ts->recharge_interval_ms  = INT_MAX;
    ts->refill_units_per_step = INT_MAX;
    twfRequire(speedlimitGetRetryDelayMs(node, line, 1) == INT_MAX, "maximum recharge interval did not remain valid");
    teardown();
}

static void testRateSettings(void)
{
    twfWorkerEnvSetup(&env, 8192, kPadding);
    const char  *keys[]        = {"bytes-per-sec", "kilo-bytes-per-sec", "mega-bytes-per-sec"};
    const double multipliers[] = {1.0, 1024.0, 1024.0 * 1024.0};
    const double invalid[]     = {0.0, -1.0, 0.49, 0x1p64, INFINITY, NAN};
    for (size_t key = 0; key < sizeof(keys) / sizeof(keys[0]); ++key)
    {
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        {
            cJSON *settings = cJSON_Parse("{\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
            cJSON_AddNumberToObject(settings, keys[key], invalid[i] / multipliers[key]);
            node_t    config  = {.node_settings_json = settings};
            tunnel_t *limiter = speedlimitTunnelCreate(&config);
            twfRequire(limiter == NULL, "invalid or unrepresentable rate was accepted");
            cJSON_Delete(settings);
        }
    }
    const double   valid[]   = {0.5, 1.49, 1.5};
    const uint64_t rounded[] = {1, 1, 2};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i)
    {
        cJSON *settings = cJSON_Parse("{\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
        cJSON_AddNumberToObject(settings, "bytes-per-sec", valid[i]);
        node_t    config  = {.node_settings_json = settings};
        tunnel_t *limiter = speedlimitTunnelCreate(&config);
        twfRequire(limiter != NULL && ((speedlimit_tstate_t *) tunnelGetState(limiter))->bytes_per_sec == rounded[i],
                   "valid fractional rate changed its nearest-byte rounding");
        tunnelDestroy(limiter);
        cJSON_Delete(settings);
    }
    twfWorkerEnvTeardown(&env);
}

static void testSharedRateArithmetic(void)
{
    rate_bucket_t bucket;
    ratebucketInit(&bucket, 0);
    ratebucketRefill(&bucket, 1, 100, 1, 0);
    twfRequire(bucket.has_clock && bucket.last_refill_ms == 0, "time zero was mistaken for an absent clock");
    ratebucketRefill(&bucket, 1, 100, 1, 999);
    twfRequire(bucket.credit == 0 && bucket.remainder == 999, "one-byte rate lost fractional refill");
    twfRequire(ratebucketRetryMs(&bucket, 1, 1, 999, 1) == 1, "one-byte retry rounded down");
    ratebucketRefill(&bucket, 1, 100, 1, 1000);
    twfRequire(ratebucketGrant(&bucket, 1, false) == 1, "one-byte rate failed to progress");
    ratebucketRefill(&bucket, 1, 100, 1, 500);
    twfRequire(bucket.last_refill_ms == 1000 && bucket.credit == 0, "older clock rewound or refilled bucket");
    ratebucketRefill(&bucket, 1, 100, 1, UINT64_MAX);
    twfRequire(bucket.credit == 100 && bucket.remainder == 0, "long idle refill did not cap safely");

    ratebucketInit(&bucket, 0);
    ratebucketRefill(&bucket, UINT64_MAX, UINT64_MAX, 1, 0);
    twfRequire(ratebucketRetryMs(&bucket, UINT64_MAX, 1, 0, UINT64_MAX) == 1000, "maximum-rate retry overflowed");
    ratebucketRefill(&bucket, UINT64_MAX, UINT64_MAX, 1, 1);
    twfRequire(bucket.credit == UINT64_MAX / 1000 && bucket.remainder == UINT64_MAX % 1000,
               "maximum-rate fractional refill overflowed");
    ratebucketRefill(&bucket, UINT64_MAX, UINT64_MAX, 1, 999);
    const uint64_t remaining = UINT64_MAX / 1000 + (UINT64_MAX % 1000 != 0);
    twfRequire(bucket.credit == UINT64_MAX - remaining, "maximum-rate refill lost precision across samples");
    ratebucketRefill(&bucket, UINT64_MAX, UINT64_MAX, 1, 1000);
    twfRequire(bucket.credit == UINT64_MAX && bucket.remainder == 0, "maximum-rate full second did not saturate");

    ratebucketInit(&bucket, 0);
    ratebucketRefill(&bucket, 1, 100, 997, 0);
    twfRequire(ratebucketRetryMs(&bucket, 1, 997, 0, 1) == 1994, "recharge-step retry lost a fractional step");
    ratebucketRefill(&bucket, 1, 100, 997, 1994);
    twfRequire(bucket.credit == 1 && bucket.remainder == 994, "recharge-step refill changed precision");
    twfRequire(ratebucketRetryMs(&bucket, 1, 1, 1994, UINT64_MAX) == UINT64_MAX,
               "unrepresentable wait did not saturate");
}

static void testQuiesce(bool up)
{
    for (unsigned blocked = 0; blocked < 2; ++blocked)
    {
        twfSetCase(blocked ? "quiesce a waiting writer" : "quiesce a pacing timer");
        setup(up, "pause", "per-line");
        if (blocked)
            pauseConsumer();
        else
            tokens(0);
        submit(ordinary("retained", 8));
        twfRequire(pendingBytes() == 8 && (blocked ? tunnelRetryPending(node, line, up) : timer() != NULL),
                   "expected a waiting writer or a pacing wake with retained input");
        twfBeginWorkerQuiesce(&env.worker);
        twfRequire(timer() == NULL && ! tunnelRetryPending(node, line, up), "dispatcher left a pacing wake or retry");
        node->onWorkerQuiesce(node, 0, wwLifecycleProcessShutdown());
        twfRequire(pendingBytes() == 8, "quiescence lost retained input before drain");
        twfDrainWorkerDispatch(&env.worker);
        node->onWorkerStop(node, 0, wwLifecycleProcessShutdown());
        twfRequire(! lineIsAlive(line) && line->aborting && ! lineInputCost(line, up).charge && ! payloads &&
                       ! finishes,
                   "dispatcher drain kept paced input or sent output during shutdown");
        teardown();
    }
}

static void testFinishDrain(bool up, bool receiver_closes)
{
    twfSetCase("SpeedLimit queues input addressed to the limiter during its final drain");
    /* UdpOverTcpClient frames datagrams for TCP but preserves the UDP source. */
    setupWithProtocols(up, "pause", "per-line", IP_PROTO_UDP, IP_PROTO_TCP, false);
    tokens(0);
    pauseConsumer();
    submit(input("ABCDEFGH", 8, WW_HAVE_SPLICE, 1));
    sbuf_t *toward_source = ordinary("retired", 7);
    if (up)
        tunnelPrevDownstreamPayload(next, line, toward_source);
    else
        tunnelNextUpstreamPayload(prev, line, toward_source);
    twfRequire(trafficshaperPending(up ? &state()->down : &state()->up) == 1, "setup did not retain both directions");
    twfRequire(producerPaused(), "source did not observe held output");
    pause_output           = true;
    close_output           = receiver_closes;
    probe_final_reentry    = true;
    tunnelCloseFrom(up ? prev : next, line);
    size_t expected = 8;
    twfRequireEqualU32(final_writes, 1, "wrong final drain callback count");
    twfRequire(received_length == expected && memoryCompare(received, "ABCDEFGH", expected) == 0,
               "Finish did not synchronously deliver the accepted bytes in order to the live receiver");
    /* The receiver's own upload hold is withdrawn when the opposite edge
     * seals. No notification may reach either endpoint after retirement. */
    twfRequire(! lineIsAlive(line) && finishes == (receiver_closes ? 0U : 1U),
               "Finish did not release only the live receiver");
    if (! receiver_closes)
        twfRequire(bytes_at_finish == 8 && ! nested_finish, "Finish overtook the synchronous final delivery");
    teardown();
}

static void testSourceFinishDuringPayload(bool up)
{
    setup(up, "pause", "per-line");
    tokens(1);
    pause_output = true;
    submit(ordinary("A", 1));
    twfRequire(producerPaused(), "producer did not observe a hold during the first handoff");
    submit(ordinary("BCD", 3)); // Already admitted before the producer observed pressure.
    tunnelCloseFrom(up ? prev : next, line);
    twfRequire(! lineIsAlive(line) && received_length == 4 && memoryCompare(received, "ABCD", 4) == 0 &&
                   finishes == 1 && bytes_at_finish == 4 && ! nested_finish,
               "queued source Finish overtook the suffix or reentered the original payload");
    teardown();
}

static void testDatagramFinish(void)
{
    /* UdpOverTcpServer decodes TCP-framed input to datagrams. */
    setupWithProtocols(true, "pause", "per-line", IP_PROTO_TCP, IP_PROTO_UDP, false);
    twfRequire(! lineIsAlive(line) && finishes == 1, "normal UDP line entered the stream shaper");
    teardown();

    setupWithProtocols(true, "drop", "per-line", IP_PROTO_TCP, IP_PROTO_UDP, false);
    tokens(0);
    pauseConsumer();
    submit(ordinary("ABCDEFGH", 8));
    tunnelCloseFrom(prev, line);
    twfRequire(finishes == 1 && received_length == 0, "UDP Finish acquired stream drain semantics");
    teardown();
}

static void packetInit(tunnel_t *t, line_t *packet)
{
    discard t;
    twfRequire(tunnelchainIsWorkerPacketLine(node->chain, packet), "packet Init opened a companion");
}

static void testWorkerPacketStop(void)
{
    setupWithProtocols(true, "pause", "per-line", 0, IP_PROTO_TCP, true);
    line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    next->fnInitU  = packetInit;
    prev->fnPacketPauseD = packetInit;
    tunnelNextUpstreamInit(prev, packet);
    tunnelPacketPrevDownstreamPause(next, packet);
    tunnelNextUpstreamPayload(prev, packet, ordinary("queued", 6));
    speedlimit_lstate_t *packet_state = lineGetState(packet, node);
    twfRequire(trafficshaperPending(&packet_state->up) == 1, "packet output was not retained");
    twfBeginWorkerQuiesce(&env.worker);
    node->onWorkerQuiesce(node, 0, wwLifecycleProcessShutdown());
    twfDrainWorkerDispatch(&env.worker);
    node->onWorkerStop(node, 0, wwLifecycleProcessShutdown());
    twfRequireLineStateZeroed(packet, node, "worker stop must release the packet state");
    twfRequirePacketHold(packet);
    twfRequire(lineCanStartWork(line, node) && state()->line == line && ! finishes,
               "SpeedLimit retired the idle borrowed line before its owner stopped");
    tunnelCloseFrom(prev, line);
    twfRequire(! lineIsAlive(line) && line->aborting && ! finishes, "owner stop did not abort the idle line");
    teardown();
}

static void testReleaseAcrossYield(bool up, unsigned count)
{
    twfSetCase("SpeedLimit does not release a producer ahead of final-write feedback");
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("Z", 1));
    tokens(1);
    feedback_count = count;
    tick();
    twfRequire(payloads == 1 && producerPaused() && ! timer() && ! tunnelInputHeld(node, line, up),
               "final write polled, blocked input or resumed the producer");
    if (count > kTunnelDispatchQuantum)
    {
        twfRequire(tunnelConsumerPaused(node, line, up) && lineRunnableEventCount(line) == 1,
                   "pressure did not survive a pending delivery across a yield");
        discard wloopProcessEvents(env.loop, 0);
    }
    twfRequire(tunnelConsumerPaused(node, line, up) && ! tunnelInputReleasing(node, line, up) && producerPaused(),
               "renewed pressure lost on local release");
    resumeConsumer();
    resumeConsumer();
    twfRequire(! producerPaused() && timer() == NULL, "producer failed to resume exactly once without fresh input");
    teardown();
}

static input_result_t holdFirstWrite(tunnel_t *t, line_t *l, input_t *incoming)
{
    if (! payloads)
        tunnelHoldInput(t, l, upstream);
    inputForward(incoming);
    return kInputReady;
}

static void testBlockedFinalWrite(bool up, bool resume_first)
{
    twfSetCase("a blocked final handoff wakes only after both the gate and consumer pressure clear");
    setupNodes(up, "pause", "per-line");
    // The relay gates input while the final consumer independently applies pressure.
    tunnel_t *relay = tunnelCreate(NULL, 0, 0);
    twfRequire(relay != NULL, "construct held relay");
    relay->fnPayloadU = relay->fnPayloadD = holdFirstWrite;
    tunnel_t *path[]                      = {prev, up ? node : relay, up ? relay : node, next};
    startPath(path, ARRAY_SIZE(path), 0, IP_PROTO_TCP, false);
    tokens(0);
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    pause_output = true;
    tokens(2);
    tick();
    pause_output = false;
    twfRequire(received_length == 1 && producerPaused() && ! timer() && tunnelReceiverPayloadPending(node, line, up),
               "a final write relied on a timer for handoff, replay or pressure release");

    for (unsigned step = 0; step < 2; ++step)
    {
        if (resume_first == (step == 0))
            resumeConsumer();
        else
            tunnelReleaseInput(relay, line, up);
        discard wloopProcessEvents(env.loop, 0);
        if (step == 0)
            twfRequire(producerPaused() && received_length == 1 && ! timer(), "one release cleared both holds");
    }
    twfRequire(received_length == 2 && memoryEqual(received, "AB", 2) && ! timer() && ! producerPaused() &&
                   ! tunnelPayloadPending(line, up),
               "relay and consumer holds failed to settle the held input in order");
    releasePath();
    tunnelDestroy(relay);
    destroyNodes();
}

static void testReplayReblocks(bool up)
{
    twfSetCase("a final replayed grant encounters a new consumer hold");
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("A", 1));
    submit(ordinary("B", 1));
    block_replay = true;
    tokens(2);
    tick();
    twfRequire(received_length == 2 && memoryEqual(received, "AB", 2) && ! timer() && producerPaused() &&
                   tunnelRetryPending(node, line, up) && ! tunnelPayloadPending(line, up),
               "release overtook a consumer hold after the last in-flight grant");
    (up ? tunnelReleaseUpstreamInput : tunnelReleaseDownstreamInput)(up ? next : prev, line);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! producerPaused() && ! tunnelRetryPending(node, line, up) && ! timer() && payloads == 2,
               "final grant polling, duplicate send or stranded source");
    teardown();
}

static void testBlockedOutput(bool up, bool final, bool cancel)
{
    twfSetCase("a blocked receiver keeps the WW cursor and final producer hold without polling");
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("AB", final ? 1 : 2));
    block_output = true;
    tokens(1);
    tick();
    if (! final)
    {
        submit(ordinary("C", 1));
        tick();
    }
    twfRequire(received_length == 1 && producerPaused() && ! timer() && tunnelRetryPending(node, line, up) &&
                   pendingBytes() == ! final && tunnelReceiverPayloadPending(node, line, up) == ! final,
               "consumer block leaked a second grant, released the producer or kept polling");
    if (cancel)
    {
        tunnelFailLine(up ? prev : next, line);
        twfRequire(! lineIsAlive(line) && received_length == 1 && ! finishes,
                   "Abort waited for a blocked receiver or leaked a suffix");
    }
    else
    {
        tokens(2);
        if (up)
            tunnelReleaseUpstreamInput(next, line);
        else
            tunnelReleaseDownstreamInput(prev, line);
        discard wloopProcessEvents(env.loop, 0);
        for (unsigned i = 0; i < 3 && timer(); ++i)
            tick();
        twfRequire(received_length == (final ? 1U : 3U) && memoryEqual(received, "ABC", received_length) &&
                       ! producerPaused() && ! timer() && ! tunnelPayloadPending(line, up),
                   "unblock failed to deliver the ordered suffix and release producer pressure");
    }
    teardown();
}

static void testLargePacedWrite(bool up, bool terminal)
{
    twfSetCase("queued stream output uses bounded handoffs, including orderly Finish");
    setup(up, "pause", "per-line");
    tokens(0);
    const uint32_t length = 2 * kTunnelPayloadHandoffBytes + 7;
    sbuf_t        *buf    = bufferpoolGetBestFit(env.pool, length, kPadding);
    sbufSetLength(buf, length);
    for (unsigned i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = (uint8_t) i;
    submit(buf);
    if (terminal)
        tunnelCloseFrom(up ? prev : next, line);
    else
    {
        tokens(length);
        tick();
        twfRequire(received_length == kTunnelPayloadHandoffBytes && producerPaused() &&
                       pendingBytes() == length - kTunnelPayloadHandoffBytes,
                   "a paced output turn consumed an oversized handoff");
        tick();
        tick();
        twfRequire(! timer(), "completed stream left a redundant release timer");
    }
    twfRequire(received_length == length && payloads == 3 && (terminal || ! producerPaused()) &&
                   lineIsAlive(line) != terminal,
               "a large queued write lost a slice or its final settlement");
    for (unsigned i = 0; i < length; ++i)
        twfRequire(received[i] == (uint8_t) i, "a large paced write reordered bytes");
    teardown();
}

static input_result_t receiveLargeQueue(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t        *buf = inputTake(incoming);
    discard        t;
    static uint8_t expected[kTunnelPayloadHandoffBytes];
    uint32_t       length = sbufGetLength(buf);
    const uint8_t  mark   = (uint8_t) (received_length / sizeof(expected));
    twfRequire(length <= sizeof(expected) - (received_length % sizeof(expected)), "paced write merged two inputs");
    memorySet(expected, mark, length);
    twfRequire(memoryEqual(sbufGetRawPtr(buf), expected, length), "large queued replay reordered input");
    received_length += length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testLargeSharedQueue(void)
{
    twfSetCase("SpeedLimit gates its own input independently of a large external WW budget");
    setup(true, "pause", "per-line");
    tokens(0);
    next->fnPayloadU = receiveLargeQueue;
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = 128U << 20});
    twfRequire(lineTryRebindBudget(prev, line, true, &shared, 128U << 20), "large WW queue binding");
    // The first retained input takes the gate. The next 64 MiB wait in WW.
    for (unsigned index = 0; index <= 64; ++index)
    {
        sbuf_t *buf = bufferpoolGetBestFit(env.pool, kTunnelPayloadHandoffBytes, kPadding);
        sbufSetLength(buf, kTunnelPayloadHandoffBytes);
        memorySet(sbufGetMutablePtr(buf), (uint8_t) index, kTunnelPayloadHandoffBytes);
        submit(buf);
    }
    twfRequire(producerPaused() && ! received_length && pendingBytes() == kTunnelPayloadHandoffBytes &&
                   lineQueuedCost(line, true).bytes == (64U << 20) && lineInputCost(line, true).bytes == (65U << 20) &&
                   ! lineRunnableEventCount(line),
               "SpeedLimit failed to separate retained and undelivered data");
    for (unsigned turn = 0; producerPaused(); ++turn)
    {
        twfRequire(turn < 128 && lineIsAlive(line), "large queue stalled or closed");
        tokens(kTransferBytes);
        if (timer())
            tick();
        else
            twfRequire(wloopProcessEvents(env.loop, 0) >= 0, "could not run large queue replay");
    }
    twfRequire(received_length == (65U << 20) && ! producerPaused() && ! trafficshaperPending(&state()->up) &&
                   ! lineInputCost(line, true).charge,
               "large replay lost bytes or released its producer early");
    teardown();
    bufferbudgetAssertEmpty(&shared);
}

static void testLargeProducer(bool up)
{
    twfSetCase("a paced producer hands 16 MiB to SpeedLimit in bounded grants");
    setup(up, "pause", "per-line");
    tunnel_t *producer = up ? prev : next;
    if (up)
        next->fnPayloadU = receiveLargeQueue;
    else
        prev->fnPayloadD = receiveLargeQueue;
    tokens(0);
    sbuf_t *source = bufferpoolGetBestFit(env.pool, kTransferBytes, kPadding);
    for (unsigned block = 0; block < kTransferBytes / kTunnelPayloadHandoffBytes; ++block)
        memorySet(
            sbufAppendSpaceInPlace(source, kTunnelPayloadHandoffBytes), (uint8_t) block, kTunnelPayloadHandoffBytes);

    for (unsigned n = 0; source || producerPaused(); ++n)
    {
        twfRequire(n < 128 && lineIsAlive(line), "large stream stalled");
        if (producerPaused())
        {
            waitForRelease();
            tokens(kTunnelPayloadHandoffBytes / 4);
            tick();
        }
        else
        {
            twfRequire(tunnelProduce(producer, line, up) == kTunnelFlowProceed, "ready producer could not advance");
            submit(tunnelTakeStreamPiece(line, &source));
        }
        const buffer_budget_cost_t retained = lineInputCost(line, up);
        twfRequire(retained.bytes <= kTunnelPayloadHandoffBytes && retained.charge < 2 * kTunnelPayloadHandoffBytes,
                   "bounded grants retained the oversized producer allocation");
    }
    twfRequire(received_length == kTransferBytes && retries == kTransferBytes / kTunnelPayloadHandoffBytes &&
                   ! lineInputCost(line, up).charge && ! timer(),
               "large producer lost its final release");
    teardown();
}

#ifdef TEST_PACED_UDP_OVER_TCP
static void testPacedDatagram(bool splice, bool truncated)
{
    twfSetCase("one-byte grants complete UDP headers and datagrams without another read");
    setupNodes(true, "pause", "per-line");
    node_t    descriptor = nodeUdpOverTcpServerGet();
    tunnel_t *decoder    = descriptor.createHandle(&descriptor);
    twfRequire(decoder != NULL, "construct UdpOverTcpServer");
    tunnel_t *path[] = {prev, node, decoder, next};
    startPath(path, ARRAY_SIZE(path), IP_PROTO_TCP, IP_PROTO_TCP, false);
    // Three complete datagrams, then an optional trailing partial header.
    const uint8_t wire[] = {0, 3, 'a', 'b', 'c', 0, 0, 0, 1, 0, 0};
    const size_t  length = sizeof(wire) - 1 + truncated;
    tokens(1);
    submit(input(wire, 1, splice, 0));
    submit(input("", 0, splice, 0));
    twfRequire(tunnelInputBytes(decoder, line, true) == 1 && ! producerPaused() && ! payloads,
               "a partial header or empty stream delivery stopped its only writer");
    submit(input(wire + 1, length - 1, splice, 0));
    for (size_t offset = 1; offset < length; ++offset)
    {
        twfRequire(timer() && producerPaused() && pendingBytes() == length - offset,
                   "the writer lost its wake or moved beyond available credit");
        tokens(1);
        tick();
    }
    twfRequire(! timer() && ! producerPaused() && payloads == 3 && received_length == 4 &&
                   memoryEqual(received, "abc\0", 4) && tunnelInputBytes(decoder, line, true) == (size_t) truncated,
               "paced decoder lost a byte, confused an empty datagram or replayed an input");
    tunnelCloseFrom(prev, line);
    twfRequire(! lineIsAlive(line) && line->aborting == truncated && finishes == ! truncated &&
                   ! lineInputCost(line, true).charge,
               "paced EOF failed to settle the right decoder state");
    releasePath();
    tunnelDestroy(decoder);
    memoryFree(descriptor.type);
    destroyNodes();
}
#endif

static void testClockDomain(void)
{
    twfSetCase("SpeedLimit token credit tracks elapsed time through a wall-clock correction");
    setup(true, "pause", "per-line");
    tokens(0);
    const uint64_t wall = env.loop->cur_time_ms;
    env.loop->cur_time_ms += 60000;
    twfRequire(speedlimitPeekAvailableUnits(node, line) == 0, "wall-clock jump manufactured token credit");
    env.loop->cur_time_ms = wall;
    env.loop->cur_hrtime += 1000U * kSpeedLimitDefaultTickMs;
    twfRequire(speedlimitPeekAvailableUnits(node, line) != 0, "monotonic recharge interval earned no credit");
    teardown();
}

int main(void)
{
    logger_t *logger = createInternalLogger(NULL, false);
    twfRequire(logger != NULL, "could not create admission diagnostic logger");
    loggerSetHandler(logger, captureAdmissionLog);
    testDatagramFinish();
    testWorkerPacketStop();
    testClockDomain();
    testLargeSharedQueue();
#ifdef TEST_PACED_UDP_OVER_TCP
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        testPacedDatagram(splice, false);
        testPacedDatagram(splice, true);
    }
#endif
    testSharedRateArithmetic();
    testRateSettings();
    testRetryRounding();
    for (unsigned up = 0; up < 2; ++up)
    {
        testReplayReblocks(up);
        testBlockedFinalWrite(up, true);
        testBlockedFinalWrite(up, false);
        testBlockedOutput(up, false, false);
        testBlockedOutput(up, true, false);
        testBlockedOutput(up, false, true);
        testLargePacedWrite(up, false);
        testLargePacedWrite(up, true);
        testFinishDrain(up, false);
        testFinishDrain(up, true);
        testSourceFinishDuringPayload(up);
        for (unsigned count = kTunnelDispatchQuantum - 1; count <= kTunnelDispatchQuantum + 1; ++count)
            testReleaseAcrossYield(up, count);
        testQuiesce(up);
        testExpiredTimer(up);
        testSealedReply(up, true);
        testSealedReply(up, false);
        testSealedReplyAtYield(up);
        testSerialLimiters(up, false, NULL);
        testSerialLimiters(up, true, NULL);
#ifdef TEST_PACED_TEMPLATE
        node_t relay = nodeTemplateGet();
        testSerialLimiters(up, false, &relay);
        testSerialLimiters(up, true, &relay);
        memoryFree(relay.type);
#endif
        testPausedTimer(up);
        testClose(up, true);
        testClose(up, false);
        testRetention(up);
        testLargeProducer(up);
        testGrantCharge(up);
        testEmptyHandoff(up);
        const char *modes[] = {"per-line", "per-worker", "all-lines"};
        for (unsigned mode = 0; mode < 3; ++mode)
        {
            testSplit(up, false, 0, modes[mode]);
#if WW_HAVE_SPLICE
            testSplit(up, true, 0, modes[mode]);
            testSplit(up, true, 4, modes[mode]);
#endif
        }
        testForwardAndDrop(up, false);
#if WW_HAVE_SPLICE
        testForwardAndDrop(up, true);
#endif
        testFallback(up);
        for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
        {
            testLostCredit(up, splice, false);
            testLostCredit(up, splice, true);
            testSplitCost(up, splice, false);
            testSplitCost(up, splice, true);
            testManyBuffersWithinCharge(up, splice, false);
            testManyBuffersWithinCharge(up, splice, true);
        }
    }
    testEmpty();
    metadata = nodeSpeedLimitGet();
    twfRequire(metadata.flags & kNodeFlagSupportsSplice, "SpeedLimit lacks splice capability");
    memoryFree(metadata.type);
    internaloggerDestroy();
    puts("SpeedLimit splice, flow control and bounded retention passed");
    return 0;
}
