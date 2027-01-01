/*
 * Covers: keepalive splice.
 * Cases: testWatchdogTimeout, testWatchdogReplies, testWatchdogPauseAndEst, testWatchdogSettings,
 * testLargeFrameBoundaries, testOrdinaryAndLarge, testEncodeClose, testControlAndRejection; the
 * driver lists the remaining cases
 * CTest: waterwall.keepaliveclient_no_splice_unit; waterwall.keepaliveclient_splice_unit;
 * waterwall.keepaliveserver_no_splice_unit; waterwall.keepaliveserver_splice_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "fixtures/worker_shutdown.h"
#include "loggers/network_logger.h"
#include "tunnel_admission.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "tunnel_stream.h"

#ifdef TEST_KEEPALIVE_SERVER
#include "KeepAliveServer/interface.h"
#include "KeepAliveServer/structure.h"
#define nodeGet         nodeKeepAliveServerGet
#define nodeCreate      keepaliveserverTunnelCreate
#define nodeState       keepaliveserver_lstate_t
#define decodeUpstream  true
#define encode(t, l, b) tunnelDownstreamPayload(t, l, b)
#define decode(t, l, b) tunnelUpstreamPayload(t, l, b)
#else
#include "KeepAliveClient/interface.h"
#include "KeepAliveClient/structure.h"
#include "fixtures/controlled_clock.h"
#define nodeGet         nodeKeepAliveClientGet
#define nodeCreate      keepaliveclientTunnelCreate
#define nodeState       keepaliveclient_lstate_t
#define decodeUpstream  false
#define encode(t, l, b) tunnelUpstreamPayload(t, l, b)
#define decode(t, l, b) tunnelDownstreamPayload(t, l, b)
#endif

#include <unistd.h>

enum
{
    kExpectedChunkBytes = 1024U * 1024U
};

static char frame_warning[2048];
static void captureDiagnostic(int level, const char *text, int length)
{
    if (level != LOG_LEVEL_WARN || length <= 0)
        return;
    // The dispatcher may also report the line ending after this warning.
    char         warning[sizeof(frame_warning)];
    const size_t bytes = min((size_t) length, sizeof(warning) - 1);
    memoryCopy(warning, text, bytes);
    warning[bytes] = '\0';
    if (strstr(warning, "invalid frame body length"))
        memoryCopy(frame_warning, warning, bytes + 1);
}

static twf_worker_env_t env;
static node_t           metadata;
static tunnel_t        *node, *prev, *next;
static tunnel_chain_t  *chain;
static line_t          *line;
static uint8_t          wire[2 * kExpectedChunkBytes + 1024], plain[2 * kExpectedChunkBytes + 1024];
static size_t           wire_length, plain_length, measured_reads;
static unsigned         wire_calls, plain_calls, finishes, inits;
static bool             measuring, inject_encode, inject_decode, close_output, require_splice;
static sbuf_t          *expected_identity;
static bool             pause_output;
static size_t           inject_large_decode;
static bool             compact_injection;
static bool             inject_stream_suffix;
static bool             inject_ping;
static bool             queue_ranges;
static unsigned         pause_wire_at;
#ifndef TEST_KEEPALIVE_SERVER
static bool inject_pong;
#endif

ssize_t __real_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes)
{
    ssize_t result = __real_read(fd, destination, bytes);
    if (measuring && result > 0)
        measured_reads += (size_t) result;
    return result;
}

static sbuf_t *ordinary(const void *data, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, length, 128);
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
}

#if WW_HAVE_SPLICE
static bool independent_sources;

static sbuf_t *pipeBytes(const void *data, uint32_t length, uint32_t prefix)
{
    const uint8_t *bytes = data;
    sbuf_t        *buf;
    if (independent_sources)
        buf = twfTrackAcquired(testSpliceSourceBuffer((uint16_t) (max(prefix, 128U)), length - prefix));
    else if (prefix <= 128)
        buf = bufferpoolGetSpliceBuffer(env.pool);
    else
    {
        buf = twfTrackAcquired(sbufCreateSplice((uint16_t) (prefix + 128)));
        twfRequire(testSpliceSourceInitPipe(buf) == 0, "create large resident-prefix pipe");
        buf->flags |= kSbufFlagSplice;
    }
    twfRequire(buf != NULL && prefix <= length, "create splice input");
    uint32_t body = length - prefix;
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], bytes + prefix, body) == (ssize_t) body,
               "populate exclusive pipe");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufShiftLeft(buf, prefix);
    memoryCopy(sbufGetMutablePtr(buf), bytes, prefix);
    return buf;
}
#endif

static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void init(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(addresscontextGetTransportOffer(lineGetDestinationAddressContext(l)) == kAddressContextTransportTcp,
               "KeepAlive did not commit TCP before forwarding Init");
    ++inits;
}

static void finish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "retired line received a second Finish");
    ++finishes;
}

static void pauseControlOutput(line_t *l)
{
#ifdef TEST_KEEPALIVE_SERVER
    tunnelHoldPressure(prev, l, false);
#else
    tunnelHoldPressure(next, l, true);
#endif
}

static input_result_t captureWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(tunnelStreamBufferFits(buf), "KeepAlive exceeded the stream handoff limit");
    if (expected_identity != NULL)
        twfRequire(buf == expected_identity, "encoder replaced a complete splice body");
    if (require_splice)
        twfRequire(sbufIsSplice(buf), "encoder materialized a feasible pipe body");
    size_t length = sbufGetLength(buf);
    twfRequire(length <= sizeof(wire) - wire_length, "wire capture overflow");
    bool saved = measuring;
    measuring  = false;
    sbufReadRangeToMemory(buf, wire + wire_length, (uint32_t) length);
    measuring = saved;
    wire_length += length;
    ++wire_calls;
    lineReuseBuffer(l, buf);
    if (wire_calls == pause_wire_at)
        pauseControlOutput(l);
    if (inject_ping)
    {
        inject_ping          = false;
        const uint8_t ping[] = {0, 0, 0, 1, 2};
        unsigned      before = wire_calls;
        decode(node, l, ordinary(ping, sizeof(ping)));
        twfRequire(wire_calls == before, "nested Ping reentered the active control reply");
    }
#ifndef TEST_KEEPALIVE_SERVER
    if (inject_pong)
    {
        inject_pong          = false;
        const uint8_t pong[] = {0, 0, 0, 1, 3};
        decode(node, l, ordinary(pong, sizeof(pong)));
    }
#endif
    if (inject_encode)
    {
        inject_encode = false;
        encode(node, l, ordinary("Z", 1));
    }
    if (close_output)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

/* Each queued buffer has its own delivery decision. */
typedef struct
{
    bool reject, committed, settled, delivered;
} range_grant_t;

static range_grant_t grants[2];

static delivery_result_t commitRange(void *context)
{
    range_grant_t *grant = context;
    twfRequire(! grant->committed && ! grant->settled, "late or repeated range commit");
    grant->committed = true;
    return grant->reject ? kDeliveryFailLine : kDeliveryAccept;
}

static void settleRange(void *context, bool delivered)
{
    range_grant_t *grant = context;
    twfRequire(! grant->settled && delivered == (grant->committed && ! grant->reject),
               "range settled twice or reached the reader without a grant");
    grant->settled   = true;
    grant->delivered = delivered;
}

static void submitRange(line_t *l, sbuf_t *buf, range_grant_t *grant)
{
    const tunnel_payload_delivery_t delivery = {.context = grant, .commit = commitRange, .settle = settleRange};
#ifdef TEST_KEEPALIVE_SERVER
    tunnel_t  *sender   = prev;
    const bool upstream = true;
#else
    tunnel_t  *sender   = next;
    const bool upstream = false;
#endif
    bool                          marker = false;
    const tunnel_payload_result_t result = tunnelSubmitPayload(sender, l, upstream, buf, &marker, &delivery);
    twfRequire(result == kTunnelPayloadQueued && marker && ! grant->committed && ! grant->settled,
               "reader entry or settlement escaped the FIFO");
}

static input_result_t capturePlain(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    if (require_splice)
        twfRequire(sbufIsSplice(buf), "decoder materialized a feasible pipe body");
    size_t length = sbufGetLength(buf);
    twfRequire(length <= sizeof(plain) - plain_length, "payload capture overflow");
    bool saved = measuring;
    measuring  = false;
    sbufReadRangeToMemory(buf, plain + plain_length, (uint32_t) length);
    measuring = saved;
    plain_length += length;
    ++plain_calls;
    lineReuseBuffer(l, buf);
    if (queue_ranges)
    {
        queue_ranges = false;
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        {
            tunnelDownstreamEst(prev, l);
        }
        const uint8_t frames[] = {0, 0, 0, 2, 1, 'B', 0, 0, 0, 2, 1, 'C'};
        submitRange(l, ordinary(frames, 6), &grants[0]);
        submitRange(l, ordinary(frames + 6, 6), &grants[1]);
        twfRequire(! finishes && plain_calls == 1 && ! tunnelInputHasItem(node, l, decodeUpstream),
                   "queued bytes reached the reader before delivery");
    }
    if (pause_output)
    {
#ifdef TEST_KEEPALIVE_SERVER
        tunnelHoldPressure(next, l, true);
#else
        tunnelHoldPressure(prev, l, false);
#endif
    }
    if (inject_decode)
    {
        inject_decode          = false;
        const uint8_t nested[] = {0, 0, 0, 2, 1, 'B'};
        decode(node, l, ordinary(nested, sizeof(nested)));
    }
    if (inject_stream_suffix)
    {
        inject_stream_suffix   = false;
        const uint8_t suffix[] = {'B', 'C', 0, 0, 0, 2, 1, 'D'};
        decode(node, l, ordinary(suffix, sizeof(suffix)));
        twfRequire(plain_calls == 1, "partial-frame reentry recursively delivered data");
    }
    if (inject_large_decode)
    {
        size_t capacity         = inject_large_decode;
        inject_large_decode     = 0;
        const uint8_t nested[]  = {0, 0, 0, 2, 1, 'B'};
        sbuf_t       *oversized = bufferpoolGetBestFit(env.pool, capacity, 128);
        sbufSetLength(oversized, sizeof(nested));
        memoryCopy(sbufGetMutablePtr(oversized), nested, sizeof(nested));
        sbuf_t *delivery = compact_injection ? tunnelTakeStreamPiece(l, &oversized) : oversized;
        if (compact_injection)
            twfRequire(oversized == NULL && sbufGetQueueCharge(delivery) < kLinePayloadLimit,
                       "producer did not release oversized backing before handoff");
        decode(node, l, delivery);
        twfRequire(plain_calls == 1 && ! tunnelInputHasItem(node, l, decodeUpstream),
                   "queued input entered the active reader");
    }
    if (close_output)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

static void setupWithSettings(const char *settings)
{
    twfBufferLedgerReset();
    wire_length = plain_length = measured_reads = 0;
    wire_calls = plain_calls = finishes = inits = 0;
    measuring = inject_encode = inject_decode = close_output = require_splice = false;
    pause_output                                                              = false;
    inject_ping                                                               = false;
    inject_large_decode                                                       = 0;
    compact_injection                                                         = false;
    inject_stream_suffix                                                      = false;
    pause_wire_at                                       = 0;
    expected_identity                                   = NULL;
#ifndef TEST_KEEPALIVE_SERVER
    inject_pong = false;
#endif
    twfWorkerEnvSetupWithBufferSizes(&env, 8192, 1024, 128, 65536, 65536);
    metadata                    = nodeGet();
    metadata.node_settings_json = settings != NULL ? cJSON_Parse(settings) : NULL;
    twfRequire(metadata.flags == kNodeFlagSupportsSplice && metadata.required_padding_left == kKeepAliveFramePrefixSize,
               "incorrect KeepAlive metadata");
    node = nodeCreate(&metadata);
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(node != NULL && prev != NULL && next != NULL, "construct KeepAlive fixture");
#ifndef TEST_KEEPALIVE_SERVER
    /* Install the real table before these cases step the cached loop clock.
     * Lazy installation is covered by the orderly-shutdown fixture. */
    ((keepaliveclient_tstate_t *) tunnelGetState(node))->worker_states[0].idle_table = localIdleTableCreate(env.loop);
#endif
    tunnelBind(prev, node);
    tunnelBind(node, next);
    tunnel_t *path[]       = {prev, node, next};
    chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    prev->fnFinishD = next->fnFinishU = finish;
    next->fnInitU               = init;
    prev->fnEstD                      = noop;
#ifdef TEST_KEEPALIVE_SERVER
    prev->fnPayloadD = captureWire;
    next->fnPayloadU = capturePlain;
#else
    next->fnPayloadU = captureWire;
    prev->fnPayloadD = capturePlain;
#endif
    line = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(prev, line);
}

static void setup(void)
{
    setupWithSettings(NULL);
}

static void quiesceWorker(void)
{
    twfBeginWorkerQuiesce(&env.worker);
    node->onWorkerQuiesce(node, 0, wwLifecycleProcessShutdown());
    twfDrainWorkerDispatch(&env.worker);
}

static void teardown(void)
{
    if (lineIsAlive(line))
        tunnelCloseFrom(prev, line);
    twfRequireLineStateZeroed(line, node, "KeepAlive retained line state");
    twfRequireEqualU32(twfLineRefCount(line), 1, "KeepAlive leaked line references");
    twfReleaseObservedLine(line);
    if (! wloopIsQuiescing(env.loop))
        quiesceWorker();
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(prev);
    tunnelDestroy(next);
#ifdef TEST_KEEPALIVE_SERVER
    tunnelDestroy(node);
#else
    keepaliveclientTunnelDestroy(node, wwLifecycleProcessShutdown());
#endif
    cJSON_Delete(metadata.node_settings_json);
    memoryFree(metadata.type);
    twfWorkerEnvTeardown(&env);
}

static void testDatagramRefusal(void)
{
    setup();
    line_t *datagram = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(datagram), kAddressContextTransportUdp);
    tunnelNextUpstreamInit(prev, datagram);
    twfRequire(inits == 1 && finishes == 1 && ! lineIsAlive(datagram),
               "KeepAlive admitted a UDP-only line or failed to close toward its owner");
    twfRequireLineStateZeroed(datagram, node, "KeepAlive retained incompatible line state");
    twfReleaseObservedLine(datagram);
    teardown();
}

#ifndef TEST_KEEPALIVE_SERVER
static void setTime(uint64_t now)
{
    env.loop->cur_hrtime = now * 1000U;
}

static void watchdogSetup(bool establish)
{
    setupWithSettings("{\"ping-interval\":10,\"sensitive-mode\":true,\"tolerance-ms\":30}");
    setTime(1000);
    if (establish)
        tunnelDownstreamEst(node, line);
}

static void tick(uint64_t now)
{
    setTime(now);
    keepaliveclient_tstate_t *ts = tunnelGetState(node);
    if (ts->worker_states[0].idle_table != NULL)
        localidletableTestRunExpiry(ts->worker_states[0].idle_table);
}

static void testPingAtClosingDeadline(void)
{
    twfSetCase("a due ping observes the line deadline before the closing table sweep");
    twfSetTimeMS(1000);
    watchdogSetup(true);
    // The adapter's local EOF must wait for its accepted write. KeepAlive
    // still has a live timer but no write can expose the expired deadline.
    tunnelHoldUpstreamInput(next, line);
    tunnelNextUpstreamPayload(prev, line, ordinary("A", 1));
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 10;
    tunnelCloseAfterInput(next, line, true);
    GSTATE.line_close_timeout_ms = previous;
    const uint64_t deadline      = twfCloseDeadlineMS(line);
    twfRequire(deadline == 1010 && linePayloadParked(line, true) && lineCanStartWork(line, node),
               "expected a parked write with the line deadline at the first ping");

    twfSetTimeMS(deadline);
    tick(deadline); // Only the KeepAlive table runs.
    twfSetTimeMS(0);
    keepaliveclient_tstate_t *ts = tunnelGetState(node);
    twfRequire(! lineIsAlive(line) && line->aborting && ! wire_calls && ! finishes &&
                   localidletableGetItemCount(ts->worker_states[0].idle_table) == 0,
               "expired line rearmed its ping or survived until the next closing sweep");
    teardown();
}

static void releaseAcceptedWrite(void *userdata)
{
    (userdata == next ? tunnelReleaseUpstreamInput : tunnelReleaseDownstreamInput)(userdata, line);
}

static void testProbeAfterEof(bool wire_eof, bool outstanding, bool late_pong)
{
    twfSetCase("KeepAlive stops probing while an adapter finishes an older write");
    twfSetTimeMS(1000);
    setupWithSettings("{\"ping-interval\":100,\"sensitive-mode\":true,\"tolerance-ms\":30}");
    setTime(1000);
    tunnelPrevDownstreamEst(next, line);
    if (outstanding)
    {
        twfSetTimeMS(1100);
        tick(1100);
    }
    twfRequire(wire_calls == (unsigned) outstanding, "unexpected probes before EOF");
    tunnel_t      *owner = wire_eof ? next : prev;
    tunnel_drain_t drain = {0};
    twfRequire(tunnelRetainDrain(owner, line, &drain), "could not arm adapter write");
    (wire_eof ? tunnelHoldUpstreamInput : tunnelHoldDownstreamInput)(owner, line);
    const uint8_t frame[] = {0, 0, 0, 2, 1, 'A'};
    if (wire_eof)
        tunnelNextUpstreamPayload(prev, line, ordinary("A", 1));
    else
        tunnelPrevDownstreamPayload(next, line, ordinary(frame, sizeof(frame)));
    tunnelCloseAfterInput(owner, line, wire_eof);
    twfRequire(tunnelReceiverPayloadPending(owner, line, wire_eof) && lineCanStartWork(line, node),
               "EOF overtook the adapter write");

    twfSetTimeMS(1130);
    if (late_pong)
    {
        const uint8_t pong[] = {0, 0, 0, 1, 3};
        setTime(1130);
        tunnelPrevDownstreamPayload(next, line, ordinary(pong, sizeof(pong)));
    }
    tick(1130);
    const keepaliveclient_lstate_t *ls = lineGetState(line, node);
    twfRequire(lineCanStartWork(line, node) && ! ls->ping_item && ! ls->pong_deadline_item && ! ls->awaiting_pong &&
                   wire_calls == (unsigned) outstanding && ! plain_calls,
               "a probe or its deadline survived EOF");
    twfRequire(tunnelRunDrain(&drain, releaseAcceptedWrite, owner) && ! lineIsAlive(line) && ! line->aborting &&
                   finishes == 2,
               "watchdog canceled the adapter drain");
    twfRequire(wire_eof ? wire_length == 5U * outstanding + sizeof(frame) &&
                              memoryEqual(wire + 5U * outstanding, frame, sizeof(frame))
                        : plain_length == 1 && plain[0] == 'A',
               "lost the write accepted before EOF");
    teardown();
    twfSetTimeMS(0);
}

static unsigned feedback_count, queued_feedback;

static void queueFeedback(tunnel_t *t, line_t *l)
{
    if (! queued_feedback)
    {
        ++feedback_count;
        return;
    }
    const unsigned count = queued_feedback;
    queued_feedback      = 0;
    for (unsigned i = 0; i < count; ++i)
        tunnelDownstreamEst(t, l);
    twfRequire(feedback_count == 0, "feedback reentered the transport");
}

static void submitFeedback(unsigned count)
{
    prev->fnEstD    = queueFeedback;
    feedback_count  = 0;
    queued_feedback = count;
    tunnelDownstreamEst(prev, line);
}

static void testWatchdogYield(void)
{
    watchdogSetup(true);
    tunnelHoldUpstreamInput(next, line);
    tick(1010);
    twfRequire(! wire_calls && ! ((nodeState *) lineGetState(line, node))->awaiting_pong,
               "an empty receiver block started an unsent ping deadline");
    tunnelReleaseUpstreamInput(next, line);
    tick(1010 + kKeepAlivePingRetryMs);
    twfRequire(wire_calls == 1 && ((nodeState *) lineGetState(line, node))->awaiting_pong,
               "a deferred ping lost its timer");
    teardown();

    for (unsigned i = kTunnelDispatchQuantum - 1; i <= kTunnelDispatchQuantum + 1; ++i)
    {
        watchdogSetup(true);
        keepaliveclient_lstate_t *ls = lineGetState(line, node);
        submitFeedback(i);
        twfRequire(feedback_count == min(i, kTunnelDispatchQuantum), "unexpected feedback delivery at yield");
        tick(1010);
        if (i > kTunnelDispatchQuantum)
        {
            twfRequire(wire_calls == 0 && ! ls->awaiting_pong && ls->pong_deadline_item == NULL &&
                           ls->next_ping_at_ms == 1010 && ls->ping_item != NULL,
                       "a pending delivery started an unsent ping deadline");
            /* The real loop updates its monotonic clock while delivering the yield.
             * Keep the idle heap on this fixture's synthetic deadline clock. */
            keepaliveclient_tstate_t *ts = tunnelGetState(node);
            localidletableTestSetNowMS(ts->worker_states[0].idle_table, 1010);
            discard wloopProcessEvents(env.loop, 0);
            localidletableTestSetNowMS(ts->worker_states[0].idle_table, 1010 + kKeepAlivePingRetryMs);
            tick(1010 + kKeepAlivePingRetryMs);
        }
        twfRequireEqualU32(feedback_count, i, "lost feedback across worker yield");
        twfRequireEqualU32(wire_calls, 1, "an expired probe was lost or duplicated across feedback");
        twfRequire(ls->awaiting_pong && ls->pong_deadline_item != NULL, "probe lost its deadline item");
        teardown();
    }

    watchdogSetup(true);
    tick(1010);
    keepaliveclient_lstate_t *ls = lineGetState(line, node);
    submitFeedback(kTunnelDispatchQuantum + 1);
    /* A failed watchdog aborts this stream, including the queued
     * Est and the accepted output waiting behind it. */
    tunnelPrevDownstreamPayload(node, line, ordinary("Z", 1));
    twfRequire(plain_calls == 0 && lineRunnableEventCount(line) == 2, "output overtook feedback");
    tick(1040);
    twfRequire(! lineIsAlive(line) && line->aborting && ! lineTunnelIsAttached(line, node) &&
                   ls->pong_deadline_item == NULL && finishes == 0 && wire_calls == 1,
               "deadline did not abort on a yielded turn");
    twfRequireLineStateZeroed(line, node, "independent expiry retained a borrowed slot");
    keepaliveclient_tstate_t *ts = tunnelGetState(node);
    localidletableTestSetNowMS(ts->worker_states[0].idle_table, 1040);
    discard wloopProcessEvents(env.loop, 0);
    twfRequire(! lineIsAlive(line), "deadline close did not retire this borrowed line");
    twfRequireEqualU32(finishes, 0, "deadline failure emitted Finish");
    twfRequireEqualU32(wire_calls, 1, "watchdog restarted after deadline");
    twfRequireEqualU32(feedback_count, kTunnelDispatchQuantum, "feedback crossed a retired slot");
    twfRequire(plain_calls == 0 && plain_length == 0, "watchdog failure allowed queued output");
    twfRequire(localidletableGetItemCount(ts->worker_states[0].idle_table) == 0, "deadline retained an idle handle");
    teardown();
}

static input_result_t captureSlowPing(tunnel_t *t, line_t *l, input_t *input)
{
    discard captureWire(t, l, input);
    /* A nested timer installation can refresh the cached clock during the send. */
    env.loop->cur_hrtime += 100 * 1000U;
    return kInputReady;
}

static line_t *first_due;
static bool    reply_at_deadline;

static input_result_t captureSweepPing(tunnel_t *t, line_t *l, input_t *input)
{
    discard captureWire(t, l, input);
    if (first_due == NULL)
    {
        first_due                              = l;
        const uint8_t                   pong[] = {0, 0, 0, 1, 3};
        const keepaliveclient_lstate_t *ls     = lineGetState(l, node);
        if (reply_at_deadline)
            setTime(ls->pong_deadline_ms);
        tunnelPrevDownstreamPayload(t, l, ordinary(pong, sizeof(pong)));
        return kInputReady;
    }

    const keepaliveclient_lstate_t *first = lineGetState(first_due, node);
    twfRequire(first_due != l && first->awaiting_pong && first->pong_deadline_item != NULL &&
                   lineRunnableEventCount(first_due) != 0,
               "queued Pong ran between due items in a single sweep");
    /* A timer installation on this other line refreshes the loop clock. */
    setTime(first->pong_deadline_ms + 1U);
    return kInputReady;
}

static void testPongDuringSweep(bool at_deadline)
{
    watchdogSetup(true);
    line_t *other = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(other), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(prev, other);
    tunnelPrevDownstreamEst(next, other);
    keepaliveclient_tstate_t *ts    = tunnelGetState(node);
    local_idle_table_t       *table = ts->worker_states[0].idle_table;
    first_due                       = NULL;
    reply_at_deadline               = at_deadline;
    next->fnPayloadU                = captureSweepPing;
    tick(1010);
    twfRequire(wire_calls == 2 && first_due != NULL, "equal deadlines missed or repeated a probe");
    line_t                         *second       = first_due == line ? other : line;
    const keepaliveclient_lstate_t *first_state  = lineGetState(first_due, node);
    const keepaliveclient_lstate_t *second_state = lineGetState(second, node);
    twfRequire(lineIsAlive(first_due) == ! at_deadline && ! first_state->awaiting_pong &&
                   first_state->pong_deadline_item == NULL && first_due->aborting == at_deadline && finishes == 0,
               "another ping changed the deadline decision for a queued Pong");
    twfRequire(lineIsAlive(second) && second_state->awaiting_pong &&
                   localidletableGetItemCount(table) == (at_deadline ? 2U : 3U),
               "reply canceled the wrong line's watchdog or duplicated the ping");
    if (lineIsAlive(other))
        tunnelCloseFrom(prev, other);
    twfRequireLineStateZeroed(other, node, "sibling retained KeepAlive state");
    twfReleaseObservedLine(other);
    teardown();
}

static void testFirstPingInterval(bool sensitive)
{
    setupWithSettings(sensitive ? "{\"ping-interval\":100,\"sensitive-mode\":true,\"tolerance-ms\":10}"
                                : "{\"ping-interval\":100,\"sensitive-mode\":false,\"tolerance-ms\":10}");
    keepaliveclient_lstate_t *ls = lineGetState(line, node);
    tick(2000);
    twfRequire(wire_calls == 0 && lineIsAlive(line), "first ping ran before transport Est");
    tunnelDownstreamEst(node, line);
    tick(2000);
    twfRequire(wire_calls == 0 && ! ls->awaiting_pong, "Est triggered an immediate first ping");
    encode(node, line, ordinary("A", 1));
    twfRequire(wire_calls == 1 && lineIsAlive(line), "waiting for the first ping blocked application data");
    setTime(2050);
    tunnelHoldPressure(prev, line, false);
    tunnelHoldPressure(next, line, true);
    tunnelDownstreamEst(node, line);
    tick(2099);
    twfRequire(wire_calls == 1 && ! ls->awaiting_pong && ls->pong_deadline_ms == 0 && lineIsAlive(line),
               "first ping escaped its interval or its unsent deadline closed the line");
    tick(2100);
    twfRequire(wire_calls == 2 && ls->awaiting_pong == sensitive && lineIsAlive(line) &&
                   memoryCompare(wire + wire_length - 5, "\0\0\0\1\2", 5) == 0,
               "Pause delayed the due first ping");
    tunnelReleaseInput(next, line, true);
    tick(2109);
    twfRequire(wire_calls == 2 && lineIsAlive(line), "Resume changed the new ping's deadline or interval");
    if (! sensitive)
    {
        tick(2199);
        twfRequire(wire_calls == 2, "regular ping interval was shortened");
        next->fnPayloadU = captureSlowPing;
        tick(2200);
        twfRequire(wire_calls == 3 && lineIsAlive(line), "regular pings stopped with the watchdog disabled");
        next->fnPayloadU = captureWire;
        tick(2300 + kKeepAlivePingRetryMs);
        twfRequire(wire_calls == 4, "a send lasting one interval lost the recurring ping");
    }
    teardown();
}

static void testWatchdogTimeout(void)
{
    watchdogSetup(true);
    tick(1010);
    twfRequire(wire_calls == 1 && memoryCompare(wire, "\0\0\0\1\2", 5) == 0, "watchdog did not send ping");
    const uint8_t partial[] = {0, 0, 0, 5, 1, 'A'};
#if WW_HAVE_SPLICE
    decode(node, line, pipeBytes(partial, sizeof(partial), 0));
#else
    decode(node, line, ordinary(partial, sizeof(partial)));
#endif
    tick(1039);
    twfRequire(lineIsAlive(line), "watchdog expired before tolerance");
    tick(1040);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0,
               "missing pong did not close borrowed connection");
    twfRequire(wire_calls == 1, "watchdog sent another ping while awaiting a reply");
    teardown();
}

static void testSeparatePingAndDeadlineItems(void)
{
    setupWithSettings("{\"ping-interval\":1000,\"sensitive-mode\":true,\"tolerance-ms\":90000}");
    setTime(1000);
    tunnelDownstreamEst(node, line);
    keepaliveclient_tstate_t *ts    = tunnelGetState(node);
    keepaliveclient_lstate_t *ls    = lineGetState(line, node);
    local_idle_table_t       *table = ts->worker_states[0].idle_table;
    local_idle_item_t        *ping  = ls->ping_item;
    twfRequire(ping != NULL && ls->pong_deadline_item == NULL && localidletableGetItemCount(table) == 1,
               "Est did not create only the ping item");
    tick(2000);
    twfRequire(wire_calls == 1 && ls->pong_deadline_item != NULL && localidletableGetItemCount(table) == 2,
               "sending a ping did not publish a separate reply deadline");
    twfRequire(localidletableTestGetDeadline(ping) == 3000 &&
                   localidletableTestGetDeadline(ls->pong_deadline_item) == 92000,
               "ping and watchdog deadlines were coupled");
    setTime(2500);
    const uint8_t pong[] = {0, 0, 0, 1, 3};
    decode(node, line, ordinary(pong, sizeof(pong)));
    twfRequire(ls->ping_item == ping && localidletableTestGetDeadline(ping) == 3000 && ls->pong_deadline_item == NULL &&
                   localidletableGetItemCount(table) == 1,
               "a timely pong rescheduled the ping or retained its watchdog");
    tick(3000);
    tick(4000);
    twfRequire(wire_calls == 2 && ls->next_ping_at_ms == 4000 && ls->pong_deadline_ms == 93000 &&
                   localidletableTestGetDeadline(ls->pong_deadline_item) == 93000,
               "waiting for a pong sent another probe or extended the watchdog");
    tick(93000);
    twfRequire(! lineIsAlive(line) && localidletableGetItemCount(table) == 0, "timeout did not cancel both idle items");
    teardown();

    setupWithSettings("{\"ping-interval\":1000,\"sensitive-mode\":true,\"tolerance-ms\":100}");
    setTime(1000);
    tunnelDownstreamEst(node, line);
    tick(2000);
    tunnelHoldPressure(next, line, true);
    tick(2099);
    twfRequire(lineIsAlive(line), "short watchdog expired early");
    tick(2100);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && wire_calls == 1,
               "the independent short watchdog waited for a ping or Resume");
    teardown();
}

static void testWatchdogReplies(void)
{
    const uint8_t pong[] = {0, 0, 0, 1, 3};
    watchdogSetup(true);
    tick(1009);
    twfRequire(wire_calls == 0, "watchdog ping escaped interval");
    tick(1010);
    setTime(1015);
    for (unsigned i = 0; i < sizeof(pong); ++i)
    {
#if WW_HAVE_SPLICE
        decode(node, line, i % 2 ? ordinary(pong + i, 1) : pipeBytes(pong + i, 1, 0));
#else
        decode(node, line, ordinary(pong + i, 1));
#endif
    }
    tunnelDownstreamEst(node, line); /* Repeated Est must not postpone the next ping. */
    tick(1019);
    twfRequire(wire_calls == 1, "timely pong accelerated the ping interval");
    tick(1020);
    twfRequire(wire_calls == 2 && lineIsAlive(line), "timely pong did not release next ping");
    const uint8_t other[] = {0, 0, 0, 2, 3, 'X', 0, 0, 0, 2, 1, 'A', 0, 0, 0, 1, 2};
    setTime(1025);
    decode(node, line, ordinary(other, sizeof(other)));
    tick(1050);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && plain_length == 1 && wire_calls == 3,
               "normal traffic, peer ping or nonempty pong satisfied watchdog");
    teardown();

    watchdogSetup(true);
    tick(1010);
    setTime(1040);
    decode(node, line, ordinary(pong, sizeof(pong)));
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0, "late pong bypassed the reply deadline");
    teardown();

    watchdogSetup(true);
    inject_pong = true;
    tick(1010);
    tick(1020);
    twfRequire(wire_calls == 2 && lineIsAlive(line), "reentrant pong was lost before ping state was published");
    close_output = true;
    setTime(1025);
    decode(node, line, ordinary(pong, sizeof(pong)));
    tick(1030);
    twfRequire(! lineIsAlive(line) && wire_calls == 3, "watchdog continued after ping callback closed line");
    teardown();
}

static void testWatchdogPauseAndEst(void)
{
    watchdogSetup(false);
    tick(2000);
    twfRequire(wire_calls == 0 && lineIsAlive(line), "watchdog ran before transport Est");
    tunnelDownstreamEst(node, line);
    tick(2010);
    twfRequire(wire_calls == 1, "watchdog did not start after Est");
    setTime(2020);
    tunnelHoldPressure(next, line, true);
    setTime(2030);
    tunnelHoldPressure(next, line, true);
    setTime(2035);
    tunnelHoldPressure(prev, line, false);
    tick(2039);
    twfRequire(lineIsAlive(line) && wire_calls == 1, "paused watchdog expired before its deadline");
    tick(2040);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0, "Pause postponed the watchdog deadline");
    teardown();

    watchdogSetup(true);
    tick(1010);
    setTime(1015);
    tunnelHoldPressure(prev, line, false);
    tunnelHoldPressure(next, line, true);
    const uint8_t pong[] = {0, 0, 0, 1, 3};
    decode(node, line, ordinary(pong, sizeof(pong)));
    tick(1020);
    twfRequire(wire_calls == 2 && lineIsAlive(line), "Pause delayed the next ping after a timely Pong");
    setTime(1025);
    tunnelReleaseInput(next, line, true);
    tick(1025);
    twfRequire(wire_calls == 2, "Resume duplicated the outstanding probe");
    setTime(1030);
    tunnelHoldPressure(next, line, true);
    tick(1049);
    twfRequire(lineIsAlive(line), "partial Resume shortened the watchdog deadline");
    tick(1050);
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0,
               "overlapping Pause or Resume extended the watchdog deadline");
    teardown();
}

static void testWatchdogSettings(void)
{
    twfSetCase("KeepAlive client settings and timer defaults");
    setupWithSettings("{\"ping-interval\":10,\"tolerance-ms\":30,\"sensitive-mode\":false}");
    const char *invalid[] = {"{\"tolerance-ms\":0}",
                             "{\"tolerance-ms\":-1}",
                             "{\"sensitive-mode\":\"yes\"}",
                             "{\"tolerance-ms\":\"30\"}",
                             "{\"tolerance-ms\":1.5}",
                             "{\"tolerance-ms\":2147483648}",
                             "{\"ping-interval\":\"10\"}",
                             "{\"ping-interval\":null}",
                             "{\"ping-interval\":0}",
                             "{\"ping-interval\":1.5}",
                             "{\"ping-interval\":1e2}",
                             "{\"ping-interval\":2147483648}"};
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node_t config             = nodeGet();
        config.node_settings_json = cJSON_Parse(invalid[i]);
        tunnel_t *candidate       = nodeCreate(&config);
        twfRequire(candidate == NULL, "watchdog accepted invalid settings");
        cJSON_Delete(config.node_settings_json);
        memoryFree(config.type);
    }
    setTime(1000);
    tunnelDownstreamEst(node, line);
    tunnelHoldPressure(prev, line, false);
    tunnelHoldPressure(next, line, true);
    tick(1010);
    tick(1000000);
    twfRequire(lineIsAlive(line) && wire_calls == 2, "Pause suppressed due probes or elapsed intervals caused a burst");
    tunnelReleaseInput(next, line, true);
    tick(1000000);
    twfRequire(wire_calls == 2, "Resume duplicated the latest timer probe");
    tick(1000010);
    twfRequire(lineIsAlive(line) && wire_calls == 3, "regular probes stopped after Resume");
    teardown();
    setup();
    const keepaliveclient_tstate_t *ts = tunnelGetState(node);
    twfRequire(! ts->sensitive_mode && ts->tolerance_ms == 90000 && ts->ping_interval_ms == 30000,
               "incorrect watchdog defaults");
    teardown();
    setupWithSettings("{\"ping-interval\":1}");
    ts = tunnelGetState(node);
    twfRequire(ts->ping_interval_ms == 1, "incorrect minimum ping interval");
    teardown();
    setupWithSettings("{\"ping-interval\":2147483647}");
    ts = tunnelGetState(node);
    twfRequire(ts->ping_interval_ms == 2147483647, "incorrect maximum ping interval");
    teardown();
}
#endif

static void testLargeFrameBoundaries(void)
{
    // At exactly two chunks the second full body has recovered the
    // first chunk's space. It cannot count those bytes as header padding.
    const uint32_t lengths[] = {kExpectedChunkBytes - 1,
                                kExpectedChunkBytes,
                                kExpectedChunkBytes + 1,
                                2 * kExpectedChunkBytes,
                                2 * kExpectedChunkBytes + 17};
    for (unsigned test = 0; test < ARRAY_SIZE(lengths); ++test)
    {
        setup();
        uint32_t length  = lengths[test];
        uint8_t *payload = memoryAllocate(length);
        for (uint32_t i = 0; i < length; ++i)
            payload[i] = (uint8_t) (i * 31);
        encode(node, line, ordinary(payload, length));
        unsigned frames = (length + kExpectedChunkBytes - 1) / kExpectedChunkBytes;
        twfRequire(wire_calls == frames, "encoder did not use the 1 MiB chunk boundary");
        twfRequire(kKeepAliveFramePrefixSize == 5 && wire_length == length + 5 * frames,
                   "incorrect large-frame prefix size");
        size_t   offset    = 0;
        uint32_t remaining = length;
        while (remaining != 0)
        {
            uint32_t network_length;
            memoryCopy(&network_length, wire + offset, sizeof(network_length));
            uint32_t chunk = min(remaining, (uint32_t) kExpectedChunkBytes);
            twfRequire(ntohl(network_length) == chunk + 1 && wire[offset + 4] == 1,
                       "incorrect 32-bit frame length or kind");
            offset += chunk + 5;
            remaining -= chunk;
        }
        for (size_t cursor = 0; cursor < wire_length;)
        {
            uint32_t count = (uint32_t) min(wire_length - cursor, 128U * 1024U);
            decode(node, line, ordinary(wire + cursor, count));
            cursor += count;
        }
        twfRequire(plain_length == length && plain_calls > frames && memoryCompare(plain, payload, length) == 0,
                   "fragmented large frames failed to stream exact payload bytes");
        memoryFree(payload);
        teardown();
    }
}

static void testShortHeadroom(void)
{
    setup();
    sbuf_t *buf = ordinary("A", 1);
    buf->data   = buf->head;
    sbufWrite(buf, "A", 1);
    encode(node, line, buf);
    twfRequire(wire_calls == 1 && wire_length == 6 && memoryCompare(wire, "\0\0\0\2\1A", 6) == 0,
               "short ordinary headroom lost framing");
#if WW_HAVE_SPLICE
    uint8_t bytes[129];
    memoryZero(bytes, sizeof(bytes));
    bytes[128] = 'Z';
    buf        = pipeBytes(bytes, sizeof(bytes), 128);
    twfRequire(sbufGetHeadroom(buf) < kKeepAliveFramePrefixSize, "short pipe fixture still has sufficient headroom");
    encode(node, line, buf);
    twfRequire(wire_calls == 2 && wire_length == 6 + 5 + sizeof(bytes) &&
                   memoryCompare(wire + 6, "\0\0\0\202\1", 5) == 0 &&
                   memoryCompare(wire + 11, bytes, sizeof(bytes)) == 0,
               "short pipe headroom lost prefix or body");
#endif
    teardown();
}

static void testOrdinaryAndLarge(void)
{
    setup();
    uint8_t *payload = memoryAllocate(200000);
    for (uint32_t i = 0; i < 200000; ++i)
        payload[i] = (uint8_t) (i * 31);
    inject_encode = true;
    encode(node, line, ordinary(payload, 200000));
    twfRequire(wire_calls == 2, "large encode or nested input lost a frame");
    inject_decode = true;
    pause_output  = true;
    decode(node, line, ordinary(wire, (uint32_t) wire_length));
    twfRequire(plain_length == 200002 && memoryCompare(plain, payload, 200000) == 0 && plain[200000] == 'Z' &&
                   plain[200001] == 'B',
               "large coalesced delivery or reentrant FIFO changed bytes");
    memoryFree(payload);
    teardown();
}

static void testEncodeClose(void)
{
    setup();
    close_output     = true;
    uint8_t *payload = memoryAllocate(kExpectedChunkBytes + 200000);
    memoryZero(payload, kExpectedChunkBytes + 200000);
    encode(node, line, ordinary(payload, kExpectedChunkBytes + 200000));
    memoryFree(payload);
    twfRequire(! lineIsAlive(line) && wire_calls == 1, "large encoder continued or retained suffix after close");
    teardown();
}

/* One delivery produces a long FIFO of reverse-direction replies. */
static void testPingBurst(void)
{
    twfSetCase("KeepAlive yields a Pong burst while another line becomes writable");
    setup();
    line_t *other = twfObservedLine(prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(other), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(prev, other);
    tunnel_t *reader = decodeUpstream ? next : prev;
    tunnelHoldInput(reader, other, decodeUpstream);
    const uint8_t message[] = {0, 0, 0, 2, 1, 'X'};
    decode(node, other, ordinary(message, sizeof(message)));
    twfRequire(! plain_calls && lineQueuedPayloadCount(other, decodeUpstream) == 1,
               "the other reader did not park its message");

    enum
    {
        count = 4097
    };
    const uint8_t ping[] = {0, 0, 0, 1, 2};
    const uint8_t pong[] = {0, 0, 0, 1, 3};
    sbuf_t       *buf    = bufferpoolGetBestFit(env.pool, count * sizeof(ping), 128);
    sbufSetLength(buf, count * sizeof(ping));
    for (unsigned i = 0; i < count; ++i)
        memoryCopy(sbufGetMutablePtr(buf) + i * sizeof(ping), ping, sizeof(ping));
    decode(node, line, buf);
    twfRequire(wire_calls > 0 && wire_calls <= kTunnelDispatchQuantum && wloopDeferPending(&env.worker.dispatch.wake) &&
                   lineQueuedPayloadCount(line, ! decodeUpstream) == count - wire_calls,
               "the Pong burst failed to yield with ordered replies pending");
    tunnelReleaseInput(reader, other, decodeUpstream);
    twfRequire(wloopProcessEvents(env.loop, 0) >= 0 && plain_calls == 1 && plain_length == 1 && plain[0] == 'X' &&
                   ! lineInputCost(other, decodeUpstream).charge && wire_calls < count,
               "the Pong burst stranded another ready reader");
    for (unsigned turn = 0; turn < count / kTunnelDispatchQuantum + 1 && wloopDeferPending(&env.worker.dispatch.wake);
         ++turn)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(lineIsAlive(line) && ! finishes && wire_calls == count && wire_length == count * sizeof(pong) &&
                   lineRunnableEventCount(line) == 0 && ! lineInputCost(line, ! decodeUpstream).charge &&
                   plain_calls == 1,
               "queued Pong burst closed the line or lost replies");
    for (unsigned i = 0; i < count; ++i)
        twfRequire(memoryCompare(wire + i * sizeof(pong), pong, sizeof(pong)) == 0, "invalid Pong in burst");
    tunnelCloseFrom(prev, other);
    twfReleaseObservedLine(other);
    teardown();
}

static void testDeferredReader(void)
{
    twfSetCase("KeepAlive processes independently queued frames after a yield");
    const uint8_t first[] = {0, 0, 0, 2, 1, 'A'};
    enum
    {
        kComplete,
        kRejectFirst,
        kRejectSecond,
        kStop,
        kRetire
    };
    for (unsigned mode = kComplete; mode <= kRetire; ++mode)
    {
#ifdef TEST_KEEPALIVE_SERVER
        if (mode == kRetire)
            continue;
        setup();
#else
        if (mode == kRetire)
        {
            watchdogSetup(true);
            tick(1010);
        }
        else
            setup();
#endif
        queue_ranges = true;
        grants[0]    = (range_grant_t) {.reject = mode == kRejectFirst};
        grants[1]    = (range_grant_t) {.reject = mode == kRejectSecond};
        decode(node, line, ordinary(first, sizeof(first)));
        twfRequire(plain_calls == 1 && lineRunnableEventCount(line) == 2 &&
                       wloopDeferPending(&env.worker.dispatch.wake),
                   "queued frames lost their FIFO position");
        if (mode == kStop)
        {
            quiesceWorker();
        }
        else
        {
#ifndef TEST_KEEPALIVE_SERVER
            if (mode == kRetire)
            {
                tick(1040);
                twfRequire(! lineTunnelIsAttached(line, node), "deadline left the decoder attached");
            }
#endif
            discard wloopProcessEvents(env.loop, 0);
        }
        const bool  active   = mode == kComplete;
        const char *expected = active ? "ABC" : mode == kRejectSecond ? "AB" : "A";
        for (unsigned i = 0; i < ARRAY_SIZE(grants); ++i)
        {
            const bool committed = active || mode == kRejectSecond || (mode == kRejectFirst && i == 0);
            twfRequire(grants[i].settled && grants[i].committed == committed &&
                           grants[i].delivered == (committed && ! grants[i].reject),
                       "wrong queued frame committed, canceled or settled");
        }
        twfRequire(plain_calls == strlen(expected) && plain_length == strlen(expected) &&
                       memoryCompare(plain, expected, plain_length) == 0,
                   "queued frame was lost or entered the reader after cancellation");
        twfRequire(lineIsAlive(line) == active && line->aborting == ! active && ! finishes,
                   "canceled reader work escaped or repeated cleanup");
        teardown();
    }
}

static void testQueuedLargeAllocation(void)
{
    setup();
    inject_large_decode   = 7U << 20;
    const uint8_t first[] = {0, 0, 0, 2, 1, 'A'};
    decode(node, line, ordinary(first, sizeof(first)));
    twfRequire(lineIsAlive(line) && plain_calls == 2 && plain_length == 2 && memoryCompare(plain, "AB", 2) == 0,
               "a fitting large allocation changed ordered delivery");
    teardown();
    setup();
    inject_large_decode = (16U << 20) + 1;
    decode(node, line, ordinary(first, sizeof(first)));
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && plain_calls == 1 && plain[0] == 'A',
               "an oversized queued allocation reached the reader or escaped cleanup");
    teardown();
    setup();
    inject_large_decode = (16U << 20) + 1;
    compact_injection   = true;
    decode(node, line, ordinary(first, sizeof(first)));
    twfRequire(lineIsAlive(line) && plain_calls == 2 && plain_length == 2 && memoryCompare(plain, "AB", 2) == 0 &&
                   ! lineInputCost(line, decodeUpstream).charge,
               "compaction before queueing changed ordered delivery or retained storage");
    teardown();
}

static void testIncrementalDelivery(void)
{
    const uint8_t first[] = {0, 0, 0, 4, 1, 'A'};
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        setup();
        inject_stream_suffix = mode == 1;
        close_output         = mode == 2;
#if WW_HAVE_SPLICE
        require_splice = mode != 1;
        measuring      = true;
        decode(node, line, pipeBytes(first, sizeof(first), 0));
#else
        decode(node, line, ordinary(first, sizeof(first)));
#endif
        if (mode == 0)
        {
            nodeState *ls = lineGetState(line, node);
            twfRequire(plain_calls == 1 && plain_length == 1 && plain[0] == 'A' && ls->reader.remaining == 2 &&
                           ! tunnelInputHasItem(node, line, decodeUpstream) &&
                           lineInputCost(line, decodeUpstream).charge == 0,
                       "partial normal data waited for the rest of its frame or retained its source");
#ifdef TEST_KEEPALIVE_SERVER
            tunnelCloseFrom(prev, line);
#else
            tunnelCloseFrom(next, line);
#endif
            twfRequire(! lineIsAlive(line) && line->aborting && ! finishes && plain_length == 1,
                       "partial body produced graceful Finish or discarded the delivered prefix");
        }
        else if (mode == 1)
        {
            nodeState *ls = lineGetState(line, node);
            twfRequire(plain_calls == 3 && plain_length == 4 && memoryCompare(plain, "ABCD", 4) == 0 &&
                           ls->reader.remaining == 0 && ! tunnelInputHasItem(node, line, decodeUpstream) &&
                           lineInputCost(line, decodeUpstream).charge == 0,
                       "reentrant suffix lost current-frame progress or following-frame order");
        }
        else
            twfRequire(! lineIsAlive(line) && plain_calls == 1 && plain_length == 1 && plain[0] == 'A',
                       "closure during partial delivery continued parsing or lost the delivered prefix");
#if WW_HAVE_SPLICE
        twfRequire(measured_reads == kKeepAliveFramePrefixSize, "incremental delivery materialized its pipe body");
#endif
        teardown();
    }
}

static void testTruncatedFrame(void)
{
    twfSetCase("KeepAlive rejects incomplete frames at Finish");
    const uint8_t bytes[] = {0, 0, 0, 2, 2}; // A Ping with its body still due.
    for (unsigned length = 1; length <= sizeof(bytes); ++length)
    {
        setup();
        decode(node, line, ordinary(bytes, length));
        decode(node, line, ordinary(bytes, 0));
        twfRequire(lineIsAlive(line) && ! wire_calls && ! plain_calls, "empty delivery completed a truncated frame");
        tunnelCloseFrom(decodeUpstream ? prev : next, line);
        twfRequire(! lineIsAlive(line) && line->aborting && line->failure.cause == kLineFailureProtocol &&
                       ! wire_calls && ! finishes && ! lineInputCost(line, decodeUpstream).charge,
                   "incomplete Ping sent a reply, finished cleanly or leaked storage");
        teardown();
    }
}

static void testFragmentedControl(void)
{
    setup();
    const uint8_t first[] = {0, 0, 0, 3, 2, 'X'};
    decode(node, line, ordinary(first, sizeof(first)));
    nodeState *ls = lineGetState(line, node);
    twfRequire(wire_calls == 0 && plain_calls == 0 && ls->reader.remaining == 1 &&
                   lineInputCost(line, decodeUpstream).charge == 0,
               "partial Ping replied early or retained its discarded body");
    const uint8_t last[] = {'Y', 0, 0, 0, 2, 1, 'Z'};
    decode(node, line, ordinary(last, sizeof(last)));
    twfRequire(wire_calls == 1 && wire_length == 5 && memoryCompare(wire, "\0\0\0\1\3", 5) == 0 && plain_calls == 1 &&
                   plain_length == 1 && plain[0] == 'Z',
               "completed fragmented control lost its effect or following data");
    teardown();
}

static void testAdvisoryControlReplies(void)
{
    const uint8_t pings[] = {0, 0, 0, 1, 2, 0, 0, 0, 1, 2};
    for (unsigned close = 0; close < 2; ++close)
    {
        setup();
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelHoldPressure(prev, line, false);
            tunnelHoldPressure(next, line, true);
        }
        twfRequire(tunnelConsumerPaused(prev, line, true) && tunnelConsumerPaused(next, line, false),
                   "repeated Pause did not relay transparently");
        pause_wire_at = 1;
        inject_ping   = true;
        close_output  = close != 0;
        decode(node, line, ordinary(pings, sizeof(pings)));
        if (close)
            twfRequire(! lineIsAlive(line) && wire_calls == 1,
                       "control reply continued after its callback closed the line");
        else
        {
            twfRequire(wire_calls == 3 && wire_length == 15 &&
                           memoryCompare(wire, "\0\0\0\1\3\0\0\0\1\3\0\0\0\1\3", 15) == 0,
                       "Pause or nested input delayed, duplicated or lost control replies");
            for (unsigned i = 0; i < 2; ++i)
            {
                tunnelReleaseInput(prev, line, false);
                tunnelReleaseInput(next, line, true);
            }
            twfRequire(! tunnelConsumerPaused(prev, line, true) && ! tunnelConsumerPaused(next, line, false) &&
                           wire_calls == 3,
                       "repeated Resume failed to relay or duplicated a control reply");
            twfRequire(tunnelIsEnabledForLine(node, line), "ongoing framing was bypassed");
        }
        teardown();
    }
}

static void testControlAndRejection(void)
{
    twfSetCase("KeepAlive control frames and invalid frame lengths");
    setup();
    const uint8_t controls[] = {0, 0, 0, 1, 2, 0, 0, 0, 1, 3, 0, 0, 0, 2, 9, 'X', 0, 0, 0, 1, 1};
    for (unsigned i = 0; i < sizeof(controls); ++i)
        decode(node, line, ordinary(controls + i, 1));
    twfRequire(plain_calls == 0 && wire_length == 5 && memoryCompare(wire, "\0\0\0\1\3", 5) == 0,
               "ping, pong, unknown or empty normal frame changed behavior");
#ifndef TEST_KEEPALIVE_SERVER
    setTime(1000);
    tunnelDownstreamEst(node, line);
    tunnelHoldPressure(next, line, true);
    tick(31000);
    twfRequire(wire_calls == 2, "Pause delayed a due timer ping");
    tunnelReleaseInput(next, line, true);
    tick(31000);
    twfRequire(wire_calls == 2, "Resume duplicated the due timer ping");
    tick(61000);
    twfRequire(wire_calls == 3, "Resume changed regular ping behavior");
#endif
    const uint8_t invalid[] = {0, 0, 0, 0, 1};
    frame_warning[0]        = '\0';
    decode(node, line, ordinary(invalid, sizeof(invalid)));
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && line->failure.cause == kLineFailureProtocol,
               "invalid frame did not close both directions with a protocol error");
    twfRequire(strstr(frame_warning, "closing connection") && strstr(frame_warning, "body_bytes=0") &&
                   strstr(frame_warning, "minimum_bytes=1") && strstr(frame_warning, "protocol_limit_bytes=1048577"),
               "invalid frame diagnostic omitted the action, observed body bytes or protocol bounds");
    teardown();

    setup();
    twfRequire(lineTryRebindBudget(node, line, decodeUpstream, NULL, 1), "could not inject a retained input refusal");
    decode(node, line, ordinary(controls, 1));
    twfRequire(! lineIsAlive(line) && line->aborting && finishes == 0 && ! lineInputCost(line, decodeUpstream).charge,
               "read admission failure did not close and release the line");
    teardown();

    const uint32_t rejected[] = {kExpectedChunkBytes + 2, UINT32_MAX};
    for (unsigned i = 0; i < ARRAY_SIZE(rejected); ++i)
    {
        setup();
        uint8_t  header[5];
        uint32_t network_length = htonl(rejected[i]);
        memoryCopy(header, &network_length, sizeof(network_length));
        header[4] = 1;
        decode(node, line, ordinary(header, 4));
        twfRequire(lineIsAlive(line), "partial wide header was rejected before the kind arrived");
        frame_warning[0] = '\0';
        decode(node, line, ordinary(header + 4, 1));
        char observed[64];
        snprintf(observed, sizeof(observed), "body_bytes=%u", rejected[i]);
        twfRequire(strstr(frame_warning, observed) && strstr(frame_warning, "protocol_limit_bytes=1048577"),
                   "wide rejected frame diagnostic truncated its observed length or omitted the limit");
        twfRequire(! lineIsAlive(line) && plain_calls == 0 && line->aborting && finishes == 0,
                   "oversized frame length waited for a body or escaped validation");
        teardown();
    }
}

#if WW_HAVE_SPLICE
static void testPipeControlDiscard(void)
{
    setup();
    const uint8_t frames[] = {0, 0, 0,   2,   2, 'P', 0, 0, 0, 2, 3, 'Q', 0, 0, 0,
                              3, 9, 'X', 'Y', 0, 0,   0, 1, 1, 0, 0, 0,   2, 1, 'Z'};
    decode(node, line, pipeBytes(frames, sizeof(frames), 0));
    twfRequire(lineIsAlive(line) && wire_calls == 1 && wire_length == 5 && memoryCompare(wire, "\0\0\0\1\3", 5) == 0 &&
                   plain_calls == 1 && plain_length == 1 && plain[0] == 'Z',
               "discarded pipe control bodies changed replies or following frame delivery");
    teardown();
}

static void testPipes(void)
{
    setup();
    uint8_t payload[4096];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t) i;
    require_splice = measuring = true;
    expected_identity          = pipeBytes(payload, sizeof(payload), 5);
    encode(node, line, expected_identity);
    expected_identity = NULL;
    twfRequire(measured_reads == 0 && wire_length == sizeof(payload) + 5, "encode read the pipe body");
    measured_reads = 0;
    decode(node, line, pipeBytes(wire, (uint32_t) wire_length, 0));
    twfRequire(measured_reads == 5 && plain_length == sizeof(payload) &&
                   memoryCompare(plain, payload, sizeof(payload)) == 0,
               "decoder read more than its fixed header or changed payload");
    teardown();

    /* Split headers and bodies alternate between ordinary and private-pipe inputs. */
    setup();
    const uint8_t fragments[] = {0, 0, 0, 5, 1, 'A', 'B', 'C', 'D', 0, 0, 0, 2, 1, 'E'};
    for (unsigned i = 0; i < sizeof(fragments); ++i)
        decode(node, line, i % 2 ? ordinary(fragments + i, 1) : pipeBytes(fragments + i, 1, 0));
    twfRequire(plain_length == 5 && memoryCompare(plain, "ABCDE", 5) == 0, "mixed fragmented frames changed order");
    teardown();

    /* A 68,000-byte resident-prefix/pipe payload now fits one frame unchanged. */
    setup();
    uint8_t *large = memoryAllocate(68000);
    for (unsigned i = 0; i < 68000; ++i)
        large[i] = (uint8_t) i;
    measuring = true;
    encode(node, line, pipeBytes(large, 68000, 60000));
    twfRequire(wire_calls == 1 && wire_length == 68005 && measured_reads == 0,
               "large splice input did not stay in one frame");
    /* Destination pressure may choose ordinary fallback; wire bytes must always be exact. */
    decode(node, line, ordinary(wire, (uint32_t) wire_length));
    twfRequire(plain_length == 68000 && memoryCompare(plain, large, 68000) == 0, "splice splitting changed bytes");
    memoryFree(large);
    teardown();

    setup();
    close_output = true;
    encode(node, line, pipeBytes(fragments, sizeof(fragments), 2));
    twfRequire(! lineIsAlive(line) && wire_calls == 1, "encoder continued after callback close");
    teardown();

    setup();
    close_output = true;
    decode(node, line, pipeBytes(fragments, sizeof(fragments), 2));
    twfRequire(! lineIsAlive(line) && plain_calls == 1, "decoder continued after callback close");
    teardown();

    setup();
    decode(node, line, pipeBytes(fragments, 6, 0));
    twfRequire(plain_calls == 1 && plain_length == 1 && plain[0] == 'A',
               "available splice body waited for frame completion");
    teardown();
}

static void testLargePipeFrame(void)
{
    setup();
    independent_sources = true;
    uint8_t *payload    = memoryAllocate(kExpectedChunkBytes);
    for (uint32_t i = 0; i < kExpectedChunkBytes; ++i)
        payload[i] = (uint8_t) (i * 17);
    encode(node, line, ordinary(payload, kExpectedChunkBytes));
    twfRequire(wire_calls == 1, "maximum payload did not produce one frame");
    measuring = true;
    for (size_t offset = 0; offset < wire_length;)
    {
        uint32_t bytes = (uint32_t) min(wire_length - offset, 8192U);
        decode(node, line, pipeBytes(wire + offset, bytes, 0));
        offset += bytes;
        twfRequire(plain_length == offset - kKeepAliveFramePrefixSize && lineIsAlive(line),
                   "available maximum-frame pipe bytes did not stream immediately");
    }
    twfRequire(plain_calls > 1 && plain_length == kExpectedChunkBytes &&
                   memoryCompare(plain, payload, kExpectedChunkBytes) == 0,
               "maximum frame from many pipes changed bytes");
    independent_sources = false;
    twfRequire(measured_reads == kKeepAliveFramePrefixSize, "streamed pipe fragments materialized application bytes");
    memoryFree(payload);
    teardown();
}
#endif

int main(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "create diagnostic capture logger");
    loggerSetLevel(logger, LOG_LEVEL_WARN);
    loggerSetHandler(logger, captureDiagnostic);
    testDatagramRefusal();
    testIncrementalDelivery();
    testTruncatedFrame();
    testFragmentedControl();
    testAdvisoryControlReplies();
#ifndef TEST_KEEPALIVE_SERVER
    testFirstPingInterval(false);
    testFirstPingInterval(true);
    testPingAtClosingDeadline();
    testProbeAfterEof(false, false, false);
    testProbeAfterEof(true, true, false);
    testProbeAfterEof(false, true, true);
    testWatchdogYield();
    testWatchdogTimeout();
    testPongDuringSweep(false);
    testPongDuringSweep(true);
    testSeparatePingAndDeadlineItems();
    testWatchdogReplies();
    testWatchdogPauseAndEst();
    testWatchdogSettings();
#endif
    testLargeFrameBoundaries();
    testShortHeadroom();
    testOrdinaryAndLarge();
    testControlAndRejection();
    testEncodeClose();
    testPingBurst();
    testQueuedLargeAllocation();
    testDeferredReader();
#if WW_HAVE_SPLICE
    testPipeControlDiscard();
    testPipes();
    testLargePipeFrame();
#endif
    networkloggerDestroy();
    puts("KeepAlive frame bytes, splice ownership, FIFO and close tests passed");
    return 0;
}
