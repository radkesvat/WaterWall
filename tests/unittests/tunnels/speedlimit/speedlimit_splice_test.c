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
#include "fixtures/controlled_clock.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "loggers/internal_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"

#include <unistd.h>

enum
{
    kPadding        = 256,
    kExpectedBytes  = 16U * 1024U * 1024U,
    kExpectedCharge = 32U * 1024U * 1024U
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

static buffer_queue_t *queue(void)
{
    return upstream ? &state()->up.queue : &state()->down.queue;
}

static wtimer_t *timer(void)
{
    return upstream ? state()->up.timer : state()->down.timer;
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

static void receive(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const bool previous = inside_payload;
    inside_payload      = true;
    if (! l->is_packet_line && lineTunnelIsAttached(l, node) && ! lineCanStartWork(l, node))
    {
        traffic_shaper_t    *discarded = upstream ? &state()->down : &state()->up;
        buffer_budget_cost_t usage     = bufferbudgetGetUsage(discarded->budget);
        twfRequire(trafficshaperPending(discarded) == 0 && usage.bytes == 0 && usage.charge == 0,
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
}

static void setupNodes(bool up, const char *work_mode, const char *limit_mode)
{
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
    node                        = speedlimitTunnelCreate(&metadata);
    prev                        = tunnelCreate(NULL, 0, 0);
    next                        = tunnelCreate(NULL, 0, 0);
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
    chain                  = twfChainCreate(path, count, packet);
    chain->supports_splice = WW_HAVE_SPLICE && ! packet;
    line                   = twfObservedLine(prev);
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
    ts->worker_buckets[0] = (speedlimit_bucket_t) {.tokens_units   = units,
                                                   .last_refill_ms = now,
                                                   .has_clock      = true,
                                                   .active_lines   = ts->worker_buckets[0].active_lines};
    atomicStoreU64Relaxed(&ts->global_bucket.tokens_units, units);
    atomicStoreU64Relaxed(&ts->global_bucket.last_refill_ms, now);
}

static void fireTimer(void *userdata)
{
    trafficshaperTimerCallback(userdata);
}

static void tick(void)
{
    wtimer_t *pending = timer();
    twfRequire(pending != NULL, "missing drain timer");
    wloopInvokeNormalCallback(env.loop, fireTimer, pending);
    /* Direct invocation leaves event-loop dispatch/reclamation to the fixture. */
    weventSetUserData(pending, NULL);
    wtimerDelete(pending);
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
    twfRequire(line->close_item && lineCanStartWork(line, node) && timer() &&
                   tunnelReceiverPayloadPending(node, line, up),
               "expected Finish behind blocked limiter input");

    /* With no credit this wake would just rearm, without a dispatch
     * submission to notice that the closing deadline has passed. */
    twfSetTimeMS(line->close_deadline_ms);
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
        twfRequire(reply->timer && reply->timer->next_timeout > (now + close_ms) * 1000 && producerPaused() &&
                       tunnelConsumerPaused(consumer, line, ! up),
                   "the live reply did not hold its producer past the close deadline");
    }
    const uint32_t timeout       = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = close_ms;
    tunnelCloseFrom(up ? prev : next, line);
    GSTATE.line_close_timeout_ms = timeout;
    if (! held)
        discard tunnelSubmitPayload(consumer, line, ! up, ordinary("R", 1), NULL, NULL);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(lineCanStartWork(line, node) && ! reply->timer && ! reply->retained_cost.charge &&
                   ! tunnelConsumerPaused(consumer, line, ! up),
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
    twfRequire(! tunnelConsumerPaused(node, line, ! up) && ! reply->retained_cost.charge,
               "a sealed reader retained pressure or credit");
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! reply->timer && ! tunnelInputHeld(node, line, ! up) && ! tunnelInputReleasing(node, line, ! up) &&
                   ! tunnelConsumerPaused(consumer, line, ! up) && received_length == 1,
               "withdrawal rearmed a sealed writer or failed to release its producer");
    finishSealedUpload(now, "ZAB");
}

static void testSerialLimiters(bool up, bool late)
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
    tunnel_t *path[] = {prev, up ? node : slow, up ? slow : node, next};
    startPath(path, ARRAY_SIZE(path), 0, IP_PROTO_TCP, false);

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
    twfRequire(payloads == 0 && bufferqueueGetLength(queue()) == 8, "paused timer sent queued bytes to its consumer");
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
    expect_splice               = splice;
    measuring                   = true;
    tokens(2);
    tick();
    twfRequire(received_length == 2 && bufferqueueGetLength(queue()) == 6 &&
                   tunnelReceiverPayloadPending(node, line, up),
               "split/reentry did not keep nested input behind the private remainder");
    twfRequire(materialized == 0, "feasible split read pipe bytes into userspace");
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

static void testBudgetedSpliceFallback(bool up)
{
#if WW_HAVE_SPLICE
    setup(up, "pause", "per-line");
    tokens(0);
    uint8_t bytes[4096];
    for (unsigned i = 0; i < sizeof(bytes); ++i)
        bytes[i] = (uint8_t) i;
    sbuf_t           *source = pipeBytes(bytes, sizeof(bytes), 7);
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(env.pool, 2048, bufferpoolGetLargeBufferPadding(env.pool), &fit),
               "query partial-output fallback geometry");
    buffer_budget_t     *budget = up ? &state()->up_budget : &state()->down_budget;
    buffer_budget_cost_t limits = bufferbudgetGetLimits(budget);
    limits.charge               = sbufGetQueueCharge(source) + fit.allocation_charge;
    // The source plus one ordinary candidate fits exactly. A simultaneous
    // splice wrapper and ordinary fallback cannot enter the retained turn.
    bufferbudgetInit(budget, limits);
    submit(source);
    admission_log[0] = '\0';
    expect_ordinary = measuring = true;
    tokens(2048);
    tick();
    twfRequire(lineIsAlive(line) && received_length == 2048 && payloads == 1,
               "refused temporary wrapper budget prevented ordinary partial progress");
    twfRequire(materialized == 2048 - 7, "budget fallback did not consume the exact granted pipe range");
    twfRequire(strstr(admission_log, "TrafficShaper: refusing") == NULL,
               "successful ordinary fallback was incorrectly reported as an input refusal");
    const buffer_budget_cost_t usage = bufferbudgetGetUsage(budget);
    twfRequire(usage.bytes == 2048 && bufferqueueGetEntryCount(queue()) == 1 &&
                   usage.charge == sbufGetQueueCharge(bufferqueueFront(queue())),
               "budget fallback retained temporary output/wrapper costs after handoff");
    expect_ordinary = false;
    tokens(2048);
    tick();
    twfRequire(received_length == sizeof(bytes) && memoryCompare(received, bytes, sizeof(bytes)) == 0,
               "budget fallback damaged the accepted FIFO remainder");
    twfRequire(bufferbudgetGetUsage(budget).bytes == 0 && bufferbudgetGetUsage(budget).charge == 0,
               "budget fallback did not settle all retained costs");
    teardown();
#else
    discard up;
#endif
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

static void testLimits(bool up, unsigned dimension)
{
    setup(up, "pause", "per-line");
    pauseConsumer();
    tokens(0);
    if (dimension == 0)
    {
        sbuf_t *buf = bufferpoolGetBestFit(env.pool, kExpectedBytes, kPadding);
        sbufSetLength(buf, kExpectedBytes);
        submit(buf);
        twfRequire(lineIsAlive(line) && bufferqueueGetLength(queue()) == kExpectedBytes,
                   "refused exact payload-byte limit");
    }
    else
    {
        const uint32_t capacity = kExpectedCharge - sizeof(sbuf_t) - kSbufAllocationAlignment - kPadding;
        sbuf_t        *buf      = bufferpoolGetBestFit(env.pool, capacity, kPadding);
        sbufSetLength(buf, 1);
        twfRequire(sbufGetQueueCharge(buf) == kExpectedCharge, "construct exact capacity charge");
        submit(buf);
        twfRequire(lineIsAlive(line) && bufferqueueGetCharge(queue()) == kExpectedCharge,
                   "refused exact retained-capacity limit");
    }
    submit(input("X", 1, WW_HAVE_SPLICE, 0));
    twfRequire(tunnelReceiverPayloadPending(node, line, up) && bufferqueueGetEntryCount(queue()) == 1,
               "late in-flight input bypassed the shaper's hold");
    tunnelFailLine(node, line);
    teardown();

    setup(up, "pause", "per-line");
    pauseConsumer();
    tokens(0);
    admission_log[0]      = '\0';
    const uint32_t length = dimension == 0 ? kExpectedBytes + 1U : 1U;
    const uint32_t capacity =
        dimension == 0 ? length : kExpectedCharge - sizeof(sbuf_t) - kSbufAllocationAlignment - kPadding + 1U;
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, capacity, kPadding);
    sbufSetLength(buf, length);
    submit(buf);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && payloads == 0,
               "overflow did not abort and settle owned data");
    twfRequire(strstr(admission_log, "TrafficShaper: refusing retained input") &&
                   strstr(admission_log, "last_used_bytes=0") && strstr(admission_log, "charge_basis=queue"),
               "retention refusal omitted action, attempted bytes or charge basis");
    if (dimension == 0)
        twfRequire(strstr(admission_log, "last_reason=local byte budget exceeded") &&
                       strstr(admission_log, "last_incoming_bytes=16777217") &&
                       strstr(admission_log, "limit_bytes=16777216"),
                   "byte-limit refusal was not paired with its exact usage and bound");
    else
        twfRequire(strstr(admission_log, "last_reason=local charge budget exceeded") &&
                       strstr(admission_log, "last_incoming_bytes=1") &&
                       strstr(admission_log, "limit_charge_bytes=33554432"),
                   "charge-limit refusal was not paired with its exact usage and bound");
    teardown();
}

static void testManyBuffersWithinCharge(bool up, bool splice)
{
    setup(up, "pause", "per-line");
    pauseConsumer();
    tokens(0);
    independent_sources = splice;
    size_t charge       = 0;
    for (unsigned i = 0; i < 1025; ++i)
    {
        sbuf_t *buf = input("", 0, splice, 0);
        charge += sbufGetQueueCharge(buf);
        submit(buf);
    }
    twfRequire(
        lineIsAlive(line) && bufferqueueGetEntryCount(queue()) == 1 && lineQueuedPayloadCount(line, up) == 1024 &&
            bufferqueueGetCharge(queue()) + lineQueuedCost(line, up).charge == charge + 1024 * tunnelQueuedEventSize(),
        "lost a charged empty buffer while the first input held the gate");
    independent_sources = false;
    tunnelFailLine(node, line);
    teardown();
}

static void testEmpty(void)
{
    setup(true, "pause", "per-line");
    tokens(0);
    submit(ordinary("A", 1));
    submit(input("", 0, WW_HAVE_SPLICE, 0));
    tokens(1);
    tick();
    twfRequire(! timer() && received_length == 1 && ! producerPaused(), "empty queued payload stalled the source");
    teardown();
}

static wtimer_t *refused_reset;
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
    discard context;
    twfRequire(queued && remaining && bytes == 1 && timer(), "missing reserved continuation");
    refused_reset = timer();
    return kTrafficShaperWait;
}

static void testResetRefusal(bool up)
{
    setup(up, "pause", "all-lines");
    tokens(0);
    submit(ordinary("AB", 2));
    twfRequire(timer() != NULL, "initial drain timer was not armed");
    traffic_shaper_t    *shaper = up ? &state()->up : &state()->down;
    traffic_shaper_ops_t ops    = *shaper->ops;
    ops.commit                  = loseCredit;
    shaper->ops                 = &ops;
    tokens(1);
    tick();
    twfRequire(! refused_reset && ! lineIsAlive(line) && line->aborting && finishes == 0 && payloads == 0,
               "refused timer reset retained the line instead of closing without output");
    twfRequireLineStateZeroed(line, node, "refused timer reset retained queues or timers");
    teardown();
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
    setup(up, "pause", "per-line");
    tokens(0);
    submit(ordinary("retained", 8));
    speedlimit_tstate_t *settings = tunnelGetState(node);
    twfRequire(settings->worker_buckets[0].active_lines == state(), "active line absent from owner inventory");
    speedlimitTunnelWorkerQuiesce(node, 0, NULL);
    twfRequire(timer() == NULL && bufferqueueGetLength(queue()) == 8,
               "quiescence did not detach timer while preserving owner-drain buffers");
    teardown();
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
    speedlimitTunnelWorkerQuiesce(node, 0, NULL);
    speedlimitTunnelWorkerStop(node, 0, NULL);
    twfRequireLineStateZeroed(packet, node, "worker stop must release the packet state");
    twfRequire(lineIsAlive(packet) && finishes == 0 && lineCanStartWork(line, node),
               "worker stop must preserve the packet and borrowed normal lines");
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

static void holdFirstWrite(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (! payloads)
        tunnelHoldInput(t, l, upstream);
    if (upstream)
        tunnelNextUpstreamPayload(t, l, buf);
    else
        tunnelPrevDownstreamPayload(t, l, buf);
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
    twfSetCase("a blocked receiver keeps the shaper's FIFO and final producer hold without polling");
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
                   bufferqueueGetLength(queue()) == ! final && tunnelReceiverPayloadPending(node, line, up) == ! final,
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
                       bufferqueueGetLength(queue()) == length - kTunnelPayloadHandoffBytes,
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

static void receiveLargeQueue(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard        t;
    static uint8_t expected[kTunnelPayloadHandoffBytes];
    uint32_t       length = sbufGetLength(buf);
    const uint8_t  mark   = (uint8_t) (received_length / sizeof(expected));
    twfRequire(length <= sizeof(expected) - (received_length % sizeof(expected)), "paced write merged two inputs");
    memorySet(expected, mark, length);
    twfRequire(memoryEqual(sbufGetRawPtr(buf), expected, length), "large queued replay reordered input");
    received_length += length;
    lineReuseBuffer(l, buf);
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
    /* The first retained input takes the gate. The next 64 MiB all fit
     * the shared queue but could not fit SpeedLimit's private FIFO. */
    for (unsigned index = 0; index <= 64; ++index)
    {
        sbuf_t *buf = bufferpoolGetBestFit(env.pool, kTunnelPayloadHandoffBytes, kPadding);
        sbufSetLength(buf, kTunnelPayloadHandoffBytes);
        memorySet(sbufGetMutablePtr(buf), (uint8_t) index, kTunnelPayloadHandoffBytes);
        submit(buf);
    }
    twfRequire(producerPaused() && ! received_length && bufferqueueGetLength(queue()) == kTunnelPayloadHandoffBytes &&
                   lineQueuedCost(line, true).bytes == (64U << 20) && ! lineRunnableEventCount(line),
               "SpeedLimit failed to gate its bounded queue");
    for (unsigned turn = 0; producerPaused(); ++turn)
    {
        twfRequire(turn < 128 && lineIsAlive(line), "large queue stalled or closed");
        tokens(kExpectedBytes);
        if (timer())
            tick();
        else
            twfRequire(wloopProcessEvents(env.loop, 0) >= 0, "could not run large queue replay");
    }
    twfRequire(received_length == (65U << 20) && ! producerPaused() && ! trafficshaperPending(&state()->up) &&
                   ! lineQueuedCost(line, true).charge,
               "large replay lost bytes or released its producer early");
    teardown();
    bufferbudgetAssertEmpty(&shared);
}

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
        testResetRefusal(up);
        testExpiredTimer(up);
        testSealedReply(up, true);
        testSealedReply(up, false);
        testSealedReplyAtYield(up);
        testSerialLimiters(up, false);
        testSerialLimiters(up, true);
        testPausedTimer(up);
        testClose(up, true);
        testClose(up, false);
        for (unsigned dimension = 0; dimension < 2; ++dimension)
            testLimits(up, dimension);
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
        testBudgetedSpliceFallback(up);
        testManyBuffersWithinCharge(up, false);
#if WW_HAVE_SPLICE
        testManyBuffersWithinCharge(up, true);
#endif
    }
    testEmpty();
    metadata = nodeSpeedLimitGet();
    twfRequire(metadata.flags & kNodeFlagSupportsSplice, "SpeedLimit lacks splice capability");
    memoryFree(metadata.type);
    internaloggerDestroy();
    puts("SpeedLimit splice, flow control and bounded retention passed");
    return 0;
}
