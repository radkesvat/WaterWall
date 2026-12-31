/*
 * Covers: reverseserver splice.
 * Cases: waiting order and cleanup, pairing, activation through hold, reentrant startup and settings
 * CTest: waterwall.reverseserver_splice_unit
 */
#include "ReverseServer/interface.h"
#include "fixtures/controlled_clock.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "reverseserver_fixture.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#if WW_HAVE_SPLICE
#include <unistd.h>
#endif

typedef struct reverse_fixture_s
{
    twf_worker_env_t env;
    tunnel_chain_t  *chain;
    twf_trace_t      prev_trace;
    twf_trace_t      next_trace;
    tunnel_t        *prev;
    tunnel_t        *next;
    tunnel_t        *relay;
    tunnel_t        *reverse;
    line_t          *u;
    line_t          *d;
    line_t          *second;
    uint8_t          upstream[8192];
    uint8_t          downstream[8192];
    uint32_t         upstream_length;
    uint32_t         downstream_length;
    sbuf_t          *expected_identity;
    void (*on_activation)(struct reverse_fixture_s *f);
    bool             close_on_payload;
    uint8_t          relay_byte;
    unsigned         activation_count;
    uint32_t         expected_close_bytes;
} reverse_fixture_t;

static reverse_fixture_t *fixture;
static uint8_t            handshake[] = {1, 2, 3};


static void ownerFinish(tunnel_t *t, line_t *line)
{
    twfRequire(line->creator == t, "ReverseServer Finish reached the wrong owner");
    twf_trace_t *trace = twfTrace(t);
    if (t == fixture->prev)
        ++trace->prev_finish;
    else
        ++trace->next_finish;
}

static void checkReceived(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    reverse_fixture_t *f = fixture;
    const bool         activation = t == f->prev && f->activation_count == 0;
    if (activation)
    {
        reverseserver_tstate_t *ts = tunnelGetState(f->reverse);
        uint8_t                 header[kReverseActivationHeaderSize];
        twfRequire(! sbufIsSplice(buf) && sbufGetLength(buf) >= sizeof(header), "activation header missing");
        sbufReadRangeToMemory(buf, header, sizeof(header));
        const uint32_t size = reverseActivationReadSize(header);
        twfRequire(size >= ts->activation_min_size && size <= ts->activation_max_size,
                   "activation size outside the configured range");
        twfRequire(sbufGetLength(buf) == size - sizeof(header), "activation handoff included application bytes");
        sbufShiftRight(buf, size - sizeof(header));
        ++f->activation_count;
    }
    if (f->expected_identity)
        twfRequire(buf == f->expected_identity, "paired relay replaced the original buffer");
    else
        twfRequire(! sbufIsSplice(buf), "unpaired replay must use ordinary storage");
    twfRequire(sbufGetHeadroom(buf) >= 64, "relay lost onward padding");
    uint8_t  *bytes  = t == f->prev ? f->downstream : f->upstream;
    uint32_t *length = t == f->prev ? &f->downstream_length : &f->upstream_length;
    twfRequire(*length + sbufGetLength(buf) <= sizeof(f->upstream), "test capture overflow");
    uint32_t received = sbufGetLength(buf);
    sbufReadRangeToMemory(buf, bytes + *length, received);
    *length += received;
    lineReuseBuffer(line, buf);
    if (activation && f->on_activation)
        f->on_activation(f);
    if (f->close_on_payload && t == f->prev)
    {
        tunnelCloseFrom(line->creator, line);
    }
}

static input_result_t receive(tunnel_t *t, line_t *line, input_t *input)
{
    checkReceived(t, line, inputTake(input));
    return kInputReady;
}

static void setupUserPath(reverse_fixture_t *f, bool relayed)
{
    memoryZero(f, sizeof(*f));
    fixture = f;
    twfWorkerEnvSetupWithBufferSizes(&f->env, 1024, 256, 96, 4096, 32768);
    f->prev             = twfCreatePrevTunnel(&f->prev_trace);
    f->next             = twfCreatePrevTunnel(&f->next_trace);
    f->next->fnEstD     = twfNextEst;
    f->prev->fnPayloadD = f->next->fnPayloadD = receive;
    f->prev->fnFinishD = f->next->fnFinishD = ownerFinish;
    f->reverse                        = tunnelCreate(
        NULL, sizeof(reverseserver_tstate_t) + sizeof(reverseserver_worker_state_t), sizeof(reverseserver_lstate_t));
    twfRequire(f->reverse != NULL, "construct reverse fixture");
    if (relayed)
    {
        f->relay = tunnelCreate(NULL, 0, 0);
        twfRequire(f->relay != NULL, "construct user relay");
        tunnelBind(f->next, f->relay);
    }
    f->chain                   = serverFixtureChain(f->prev, relayed ? f->relay : f->next, f->reverse);
    reverseserver_tstate_t *ts = tunnelGetState(f->reverse);
    ts->handshake_bytes        = handshake;
    ts->handshake_length       = sizeof(handshake);
    ts->activation_min_size = ts->activation_max_size = 64;
    f->u                                              = createTcpLine(f->next);
    f->d                                              = createTcpLine(f->prev);
    tunnelNextUpstreamInit(f->d->creator, f->d);
}

static void setup(reverse_fixture_t *f)
{
    setupUserPath(f, false);
}

static void initUser(reverse_fixture_t *f)
{
    tunnelNextUpstreamInit(f->u->creator, f->u);
}

static void stopWorker(reverse_fixture_t *f)
{
    const ww_lifecycle_context_t *context          = wwLifecycleProcessShutdown();
    const uint32_t                reverse_finishes = f->prev_trace.prev_finish;
    const uint32_t                user_finishes    = f->next_trace.next_finish;
    twfBeginWorkerQuiesce(&f->env.worker);
    reverseserverQuiesceDrains(f->reverse, 0, context);
    twfRequire(twfComponentTimers(f->env.loop) == 0, "ReverseServer left a drain timer armed after worker Quiesce");
    twfDrainWorkerDispatch(&f->env.worker);
    reverseserverStopDrains(f->reverse, 0, context);
    twfRequire(f->prev_trace.prev_finish == reverse_finishes && f->next_trace.next_finish == user_finishes,
               "worker shutdown emitted an ordinary Finish");
}

static void teardown(reverse_fixture_t *f)
{
    if (! wloopIsQuiescing(f->env.loop))
    {
        tunnelCloseFrom(f->prev, f->d);
        tunnelCloseFrom(f->next, f->u);
    }
    twfReleaseObservedLine(f->u);
    twfReleaseObservedLine(f->d);
    if (f->second)
        twfReleaseObservedLine(f->second);
    reverseserver_tstate_t *ts = tunnelGetState(f->reverse);
    twfRequire(ts->workers[0].active == NULL && atomicLoad(&ts->workers[0].incoming) == 0,
               "server retained a half or transfer");
    twfChainDestroy(f->chain);
    if (f->relay)
        tunnelDestroy(f->relay);
    tunnelDestroy(f->reverse);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    twfWorkerEnvTeardown(&f->env);
    fixture = NULL;
}

static sbuf_t *payload(const void *data, uint32_t length, bool splice, uint32_t prefix)
{
    buffer_pool_t *pool = fixture->env.pool;
    if (! splice)
    {
        sbuf_t *buf = bufferpoolGetBestFit(pool, length, 96);
        sbufWrite(buf, data, length);
        sbufSetLength(buf, length);
        return buf;
    }
#if WW_HAVE_SPLICE
    sbuf_t *buf = bufferpoolGetSpliceBuffer(pool);
    twfRequire(buf != NULL && prefix <= length && prefix <= 32, "allocate splice fixture");
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) data + prefix, length - prefix) ==
                   (ssize_t) (length - prefix),
               "populate private pipe");
    buf->capacity = buf->initial_headroom + length - prefix;
    sbufSetLength(buf, length - prefix);
    sbufShiftLeft(buf, prefix);
    sbufWrite(buf, data, prefix);
    return buf;
#else
    discard data;
    discard length;
    discard prefix;
    twfRequire(false, "splice fixture on unsupported build");
    return NULL;
#endif
}

static void requireOrdinaryPending(line_t *line, const void *bytes, uint32_t length)
{
    reverseserver_lstate_t *ls = lineGetState(line, fixture->reverse);
    twfRequire(bufferqueueGetLength(&ls->pending) == length, "waiting length changed");
    uint32_t offset = 0;
    c_foreach(entry, ww_sbuffer_queue_t, ls->pending.q)
    {
        const sbuf_t *buf = *entry.ref;
        twfRequire(! sbufIsSplice(buf), "waiting buffer must be ordinary");
        twfRequire(memcmp(sbufGetRawPtr(buf), (const uint8_t *) bytes + offset, sbufGetLength(buf)) == 0,
                   "waiting bytes changed");
        offset += sbufGetLength(buf);
    }
}

static void testPairing(bool local_first, bool splice, bool close_on_replay)
{
    twfSetCase("split handshake, waiting merge, pair replay and opaque relay");
    reverse_fixture_t f;
    setup(&f);
    if (local_first)
    {
        initUser(&f);
        tunnelNextUpstreamPayload(f.u->creator, f.u, payload("lo", 2, splice, 0));
        requireOrdinaryPending(f.u, "lo", 2);
        tunnelNextUpstreamPayload(f.u->creator, f.u, payload("cal", 3, ! splice && WW_HAVE_SPLICE, 0));
        requireOrdinaryPending(f.u, "local", 5);
    }
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, 1, splice, 0));
    twfRequire(((reverseserver_lstate_t *) lineGetState(f.d, f.reverse))->handshake_read == 1,
               "split handshake did not retain its bounded parser position");
    const uint8_t rest[] = {2, 3, 'r', 'e'};
    f.close_on_payload   = close_on_replay && local_first;
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(rest, sizeof(rest), splice, splice ? 1 : 0));
    settleReplay();
    if (! local_first)
    {
        requireOrdinaryPending(f.d, "re", 2);
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload("mote", 4, splice, 0));
        requireOrdinaryPending(f.d, "remote", 6);
        f.close_on_payload = close_on_replay;
        initUser(&f);
        settleReplay();
        if (! close_on_replay)
        {
            f.expected_identity = payload("local", 5, splice, 0);
            tunnelNextUpstreamPayload(f.u->creator, f.u, f.expected_identity);
            f.expected_identity = NULL;
        }
    }
    const uint32_t local_length = close_on_replay ? 0 : 5;
    twfRequire(f.activation_count == 1, "pair did not emit exactly one activation");
    twfRequire(f.downstream_length == local_length && memcmp(f.downstream, "local", local_length) == 0,
               "local replay changed bytes");
    const char *expected = local_first ? "re" : "remote";
    twfRequire(f.upstream_length == strlen(expected) && memcmp(f.upstream, expected, strlen(expected)) == 0,
               "reverse handshake stripping/replay changed bytes");
    if (close_on_replay)
    {
        twfRequire(! lineIsAlive(f.u) && ! lineIsAlive(f.d), "reentrant close left a live half");
        twfRequire(f.next_trace.next_finish == 1 && f.prev_trace.prev_finish == 0,
                   "reentrant close did not finish only its surviving side");
    }
    else
    {
        uint8_t opaque[3000];
        for (uint32_t i = 0; i < sizeof(opaque); ++i)
            opaque[i] = (uint8_t) i;
        f.expected_identity = payload(opaque, sizeof(opaque), splice, splice ? 4 : 0);
        tunnelNextUpstreamPayload(f.d->creator, f.d, f.expected_identity);
        twfRequire(memcmp(f.upstream + strlen(expected), opaque, sizeof(opaque)) == 0, "opaque upstream differs");
        f.expected_identity = payload(opaque, sizeof(opaque), splice, splice ? 4 : 0);
        tunnelNextUpstreamPayload(f.u->creator, f.u, f.expected_identity);
        twfRequire(memcmp(f.downstream + 5, opaque, sizeof(opaque)) == 0, "opaque downstream differs");
        tunnelHoldPressure(f.d->creator, f.d, false);
        twfRequire(tunnelConsumerPaused(f.next, f.u, true), "paired upload pressure missed its source");
        tunnelReleaseInput(f.d->creator, f.d, false);
        tunnelHoldPressure(f.u->creator, f.u, false);
        twfRequire(tunnelConsumerPaused(f.prev, f.d, true), "paired download pressure missed its source");
        tunnelReleaseInput(f.u->creator, f.u, false);
        settleReplay();
        twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && ! tunnelConsumerPaused(f.next, f.u, true),
                   "paired upstream pressure mapping changed");
        twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && ! tunnelConsumerPaused(f.prev, f.d, true),
                   "paired downstream pressure mapping changed");
    }
    teardown(&f);
}

static void testUnpairedClose(bool splice, unsigned mode)
{
    twfSetCase("invalid or incomplete handshake and waiting overflow cleanup");
    reverse_fixture_t f;
    setup(&f);
    if (mode == 2)
        initUser(&f);
    if (mode < 2)
    {
        const uint8_t invalid[] = {1, 2, 9};
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload(invalid, mode ? 1 : 3, splice, 0));
        twfRequire(lineIsAlive(f.d) == (mode == 1), "invalid/incomplete handshake closure changed");
        if (mode == 1)
        {
            twfRequire(! tunnelInputHasItem(f.reverse, f.d, true), "compared handshake byte was retained");
            tunnelCloseFrom(f.prev, f.d);
            twfRequire(! lineIsAlive(f.d) && f.d->aborting && ! f.activation_count,
                       "truncated handshake accepted EOF or published a spare");
        }
    }
    else
    {
        const bool local = mode == 2;
        line_t    *line  = local ? f.u : f.d;
        if (! local)
            tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), splice, 0));
        uint8_t bytes[4096];
        memorySet(bytes, 'x', sizeof(bytes));
        uint32_t limit = kReverseServerPendingBytes;
        for (uint32_t total = 0; total < limit;)
        {
            uint32_t count = min((uint32_t) sizeof(bytes), limit - total);
            /* Isolate logical-byte equality from splice materialization into
             * this fixture's deliberately oversized 32 KiB pool tier. */
            sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(count, 96));
            sbufWrite(buf, bytes, count);
            sbufSetLength(buf, count);
            tunnelNextUpstreamPayload(line->creator, line, buf);
            total += count;
        }
        twfRequire(lineIsAlive(line), "waiting closed at the exact byte limit");
        sbuf_t *buf = payload(bytes, 1, splice, 0);
        tunnelNextUpstreamPayload(line->creator, line, buf);
        twfRequire(! lineIsAlive(line), "waiting overflow did not close its owner");
    }
    teardown(&f);
}

static void testFragmentedHandshakeRejection(bool splice, uint32_t mismatch_offset)
{
    twfSetCase("fragmented handshake rejects mismatches only after the configured length arrives");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    uint8_t candidate[sizeof(handshake)];
    memoryCopy(candidate, handshake, sizeof(candidate));
    candidate[mismatch_offset] ^= 0x80;

    for (uint32_t i = 0; i < sizeof(candidate) - 1; ++i)
    {
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload(candidate + i, 1, splice, 0));
        twfRequire(lineIsAlive(f.d), "partial handshake exposed a mismatching prefix through early close");
        reverseserver_lstate_t *ls = lineGetState(f.d, f.reverse);
        reverseserver_tstate_t *ts = tunnelGetState(f.reverse);
        twfRequire(ls->handshake_read == i + 1 && ls->phase == kReverseHalfOpening &&
                       ! tunnelConsumerPaused(f.prev, f.d, true) &&
                       atomicLoad(&ts->workers[0].reverse_links.count) == 0,
                   "partial handshake was admitted, paused or lost its received offset");
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload("", 0, false, 0));
        twfRequire(lineIsAlive(f.d) && f.activation_count == 0 && f.prev_trace.prev_finish == 0,
                   "empty input exposed a partial handshake result");
    }

    const uint8_t final[] = {candidate[sizeof(candidate) - 1], 't', 'a', 'i', 'l'};
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(final, sizeof(final), splice, splice ? 1 : 0));
    twfRequire(! lineIsAlive(f.d) && lineIsAlive(f.u) && f.prev_trace.prev_finish == 1 && f.next_trace.next_finish == 0,
               "complete mismatching handshake did not close only its reverse owner");
    twfRequire(f.activation_count == 0 && f.upstream_length == 0 && f.downstream_length == 0,
               "invalid handshake activated a pair or forwarded its coalesced tail");
    teardown(&f);
}

static void testSilentPairing(bool user_first, bool splice, bool paused)
{
    twfSetCase("silent user pairs on Init and receives a server greeting");
    reverse_fixture_t f;
    setup(&f);
    if (user_first)
        initUser(&f);
    if (paused)
        tunnelHoldPressure(f.d->creator, f.d, false);
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), splice, 0));
    settleReplay();
    if (! user_first)
        initUser(&f);
    settleReplay();
    twfRequire(f.activation_count == 1 && f.downstream_length == 0, "silent user did not activate exactly once");
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload("SSH-2.0-test\r\n", 14, false, 0));
    twfRequire(f.upstream_length == 14 && memcmp(f.upstream, "SSH-2.0-test\r\n", 14) == 0,
               "silent user missed the server greeting");
    if (paused)
    {
        tunnelReleaseInput(f.d->creator, f.d, false);
        settleReplay();
        twfRequire(f.activation_count == 1, "silent user's activation repeated on release");
    }
    teardown(&f);
}

static void testPausedActivation(bool close_waiting, bool splice, uint32_t activation_size)
{
    twfSetCase("activation passes hold once while application backlog waits for release");
    reverse_fixture_t f;
    setup(&f);
    reverseserver_tstate_t *ts = tunnelGetState(f.reverse);
    ts->activation_min_size = ts->activation_max_size = activation_size;
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("queued", 6, splice, 0));
    tunnelHoldPressure(f.d->creator, f.d, false);
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), splice, 0));
    settleReplay();
    twfRequire(f.activation_count == 1 && f.downstream_length == 0, "hold blocked activation or released user backlog");
    requireOrdinaryPending(f.u, "queued", 6);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("tail", 4, splice, 0));
    twfRequire(f.activation_count == 1 && f.downstream_length == 0, "new input bypassed older paused user backlog");
    if (! close_waiting)
    {
        tunnelReleaseInput(f.d->creator, f.d, false);
        settleReplay();
        twfRequire(f.activation_count == 1 && f.downstream_length == 10 && memcmp(f.downstream, "queuedtail", 10) == 0,
                   "release did not preserve application FIFO or repeated activation");
        f.expected_identity = payload("direct", 6, splice, 0);
        tunnelNextUpstreamPayload(f.u->creator, f.u, f.expected_identity);
        twfRequire(f.downstream_length == 16 && memcmp(f.downstream + 10, "direct", 6) == 0,
                   "unpaused paired forwarding changed direct payload");
    }
    teardown(&f);
}

static void fixtureFinishHalf(reverse_fixture_t *f, line_t *line)
{
    twfRequire(f == fixture, "inactive ReverseServer fixture");
    tunnelCloseFrom(line->creator, line);
}

static input_result_t ownerLoss(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    twfRequire(t == line->creator, "wrong owner delivered transport loss");
    tunnelCloseFrom(t, line);
    return kInputReady;
}

static void postOwnerLoss(line_t *line)
{
    line->creator->fnPayloadU = ownerLoss;
    tunnelUpstreamPayload(line->creator, line, payload("close", 5, false, 0));
}

static input_result_t closeDestinationOnPayload(tunnel_t *t, line_t *line, input_t *input)
{
    checkReceived(t, line, inputTake(input));
    fixtureFinishHalf(fixture, line);
    return kInputReady;
}

static void requireCloseAfterPayload(tunnel_t *t, line_t *line)
{
    const bool reverse = t == fixture->prev;
    twfRequire(line == (reverse ? fixture->d : fixture->u), "Finish reached the wrong half's receiver");
    line_t        *source   = reverse ? fixture->u : fixture->d;
    const uint32_t received = reverse ? fixture->downstream_length : fixture->upstream_length;
    twfRequireLineStateZeroed(source, fixture->reverse, "source half remained associated during sibling Finish");
    twfRequireLineStateZeroed(line, fixture->reverse, "drained half remained associated during its Finish");
    twfRequire(! lineIsAlive(source), "sibling Finish nested before source retirement");
    twfRequireEqualU32(received, fixture->expected_close_bytes, "ReverseServer sent Finish before its accepted bytes");
    ownerFinish(t, line);
}

typedef enum close_case_e
{
    kCloseAfterResume,
    kCloseWithoutPayload,
    kClosePeerBeforeResume,
    kClosePeerDuringPayload,
    kCloseAtDeadline,
    kCloseOnWorkerStop,
} close_case_t;

static void testPairedClose(bool from_user, bool splice, close_case_t scenario)
{
    twfSetCase(from_user ? "paired user Finish drains to the reverse transport"
                         : "paired reverse Finish drains to the user transport");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), splice, 0));
    settleReplay();
    line_t *source      = from_user ? f.u : f.d;
    line_t *destination = from_user ? f.d : f.u;
    tunnelHoldPressure(destination->creator, destination, false);
    const char body[] = "queuedtail";
    if (scenario != kCloseWithoutPayload)
    {
        tunnelNextUpstreamPayload(source->creator, source, payload(body, 6, splice, 0));
        tunnelNextUpstreamPayload(source->creator, source, payload(body + 6, 4, splice, 0));
    }
    const uint32_t *received = from_user ? &f.downstream_length : &f.upstream_length;
    twfRequire(*received == 0, "paired payload bypassed destination hold");
    f.prev->fnFinishD = f.next->fnFinishD = requireCloseAfterPayload;
    f.expected_close_bytes          = scenario == kCloseAfterResume ? sizeof(body) - 1 : 0;
    fixtureFinishHalf(&f, source);
    settleReplay();
    reverseserver_tstate_t *ts = tunnelGetState(f.reverse);
    if (scenario != kCloseWithoutPayload)
    {
        twfRequire(lineIsAlive(destination) && *received == 0, "source Finish bypassed the surviving destination hold");
        reverseserver_lstate_t *receiver = lineGetState(destination, f.reverse);
        twfRequire(ts->workers[0].active == receiver && ! receiver->next_active && twfComponentTimers(f.env.loop) == 1,
                   "worker lost the surviving half or its close timer");
        const uint64_t deadline_ms = receiver->close_drain.deadline_ms;
        tunnelHoldPressure(destination->creator, destination, false);
        twfRequire(deadline_ms != 0 && receiver->close_drain.deadline_ms == deadline_ms,
                   "duplicate hold restarted the close deadline");
        if (scenario == kClosePeerBeforeResume)
            fixtureFinishHalf(&f, destination);
        else if (scenario == kCloseAtDeadline)
        {
            receiver->close_drain.deadline_ms = getHRTimeUs() / 1000U;
            twfRequire(wtimerReset(receiver->close_drain.timer, 1), "failed to advance drain timer in close fixture");
            for (unsigned int attempt = 0; attempt < 4 && lineIsAlive(destination); ++attempt)
                discard wloopProcessEvents(f.env.loop, 10);
        }
        else if (scenario == kCloseOnWorkerStop)
            stopWorker(&f);
        else
        {
            if (scenario == kClosePeerDuringPayload)
            {
                if (from_user)
                    f.prev->fnPayloadD = closeDestinationOnPayload;
                else
                    f.next->fnPayloadD = closeDestinationOnPayload;
            }
            tunnelReleaseInput(destination->creator, destination, false);
        }
    }
    if (scenario != kCloseOnWorkerStop)
        settleReplay();
    const bool aborted = scenario == kCloseAtDeadline || scenario == kCloseOnWorkerStop;
    const bool finish  = scenario == kCloseAfterResume || scenario == kCloseWithoutPayload;
    twfRequire(destination->aborting == aborted, "paired drain used the wrong close reason");
    const uint32_t delivered = scenario == kClosePeerDuringPayload ? 6 : f.expected_close_bytes;
    twfRequireEqualU32(*received, delivered, "paired close delivered the wrong number of bytes");
    twfRequire(memoryEqual(from_user ? f.downstream : f.upstream, body, delivered), "paired close changed FIFO bytes");
    twfRequireEqualU32(f.activation_count, 1, "paired close repeated the activation prefix");
    twfRequireEqualU32(f.prev_trace.prev_finish, from_user && finish, "reverse Finish count changed");
    twfRequireEqualU32(f.next_trace.next_finish, ! from_user && finish, "user Finish count changed");
    twfRequire(! lineIsAlive(destination), "paired close retained its destination line");
    twfRequire(ts->workers[0].active == NULL && twfComponentTimers(f.env.loop) == 0,
               "paired close retained a half or a close timer");
    twfRequireNoLeakedBuffers();
    teardown(&f);
}

static void queueDuringActivation(reverse_fixture_t *f)
{
    tunnelNextUpstreamPayload(f->u->creator, f->u, payload("tail", 4, WW_HAVE_SPLICE, 0));
    tunnelNextUpstreamPayload(f->d->creator, f->d, payload("new", 3, WW_HAVE_SPLICE, 0));
    twfRequire(f->downstream_length == 0 && f->upstream_length == 0,
               "reentrant input or release bypassed the activation handoff barrier");
}

static void resumeDuringActivation(reverse_fixture_t *f)
{
    tunnelReleaseInput(f->d->creator, f->d, false);
    queueDuringActivation(f);
}

static void pauseDuringActivation(reverse_fixture_t *f)
{
    tunnelHoldPressure(f->d->creator, f->d, false);
    queueDuringActivation(f);
}

static void testActivationReentry(bool splice, bool resume)
{
    twfSetCase("reentrant activation preserves FIFO and the latest hold permission");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("head", 4, splice, 0));
    if (resume)
        tunnelHoldPressure(f.d->creator, f.d, false);
    f.on_activation         = resume ? resumeDuringActivation : pauseDuringActivation;
    const uint8_t initial[] = {1, 2, 3, 'o', 'l', 'd'};
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(initial, sizeof(initial), splice, 0));
    settleReplay();
    twfRequire(f.activation_count == 1 && f.upstream_length == 6 && memcmp(f.upstream, "oldnew", 6) == 0,
               "activation reordered reverse-side startup data");
    if (! resume)
    {
        twfRequire(f.downstream_length == 0, "hold during activation released application backlog");
        requireOrdinaryPending(f.u, "headtail", 8);
        tunnelReleaseInput(f.d->creator, f.d, false);
        settleReplay();
    }
    twfRequire(f.activation_count == 1 && f.downstream_length == 8 && memcmp(f.downstream, "headtail", 8) == 0,
               "activation reordered user startup data or was repeated on release");
    teardown(&f);
}

static void resumeBeforeActivation(tunnel_t *t, line_t *d)
{
    reverse_fixture_t *f = fixture;
    twfRequire(t == f->prev && d == f->d, "startup Est reached the wrong half");
    tunnelReleaseInput(f->d->creator, f->d, false);
    tunnelNextUpstreamPayload(f->u->creator, f->u, payload("tail", 4, false, 0));
}

static void closeBeforeActivation(tunnel_t *t, line_t *d)
{
    reverse_fixture_t *f = fixture;
    twfRequire(t == f->prev && d == f->d, "startup Est reached the wrong half");
    tunnelCloseFrom(d->creator, d);
}

static void testActivationEstReentry(bool close)
{
    twfSetCase("a held source can close or add input before activation");
    reverse_fixture_t f;
    if (close)
    {
        // With no matching user the source hold belongs to a waiting
        // spare. A later user must remain eligible for a new connection.
        setup(&f);
        f.prev->fnEstD = closeBeforeActivation;
        tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
        twfRequire(tunnelConsumerPaused(f.prev, f.d, true), "waiting spare did not hold its producer");
        tunnelDownstreamEst(f.prev, f.d);
        initUser(&f);
        settleReplay();
        twfRequire(lineIsAlive(f.u) && ! lineIsAlive(f.d) && f.activation_count == 0 && f.downstream_length == 0,
                   "unpaired Finish changed a later waiting half or sent output");
        teardown(&f);
    }
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("head", 4, false, 0));
    tunnelHoldPressure(f.d->creator, f.d, false);
    f.prev->fnEstD = close ? closeBeforeActivation : resumeBeforeActivation;
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
    twfRequire(tunnelConsumerPaused(f.prev, f.d, true), "pending activation lost its source hold");
    tunnelDownstreamEst(f.prev, f.d);
    settleReplay();
    if (close)
    {
        // The handshake handler paired both halves before the next
        // Est arrived. The failed pair must withdraw both memberships.
        twfRequire(! lineIsAlive(f.u) && ! lineIsAlive(f.d) && f.activation_count == 0 && f.downstream_length == 0 &&
                       f.next_trace.next_finish == 1 && f.prev_trace.prev_finish == 0,
                   "failure before activation leaked the matched user or emitted a prefix");
    }
    else
    {
        twfRequire(f.activation_count == 1 && f.downstream_length == 8 && memcmp(f.downstream, "headtail", 8) == 0,
                   "source reentry reordered activation and application data");
    }
    teardown(&f);
}

static void sealWithHandshake(tunnel_t *owner, line_t *line)
{
    reverse_fixture_t *f = fixture;
    tunnelNextUpstreamPayload(owner, line, payload(handshake, sizeof(handshake), false, 0));
    tunnelCloseFrom(owner, line);
    initUser(f);
}

static void testWithdrawnSpare(bool published)
{
    twfSetCase("ReverseServer skips a sealed spare before and after publication");
    reverse_fixture_t f;
    setup(&f);
    if (published)
    {
        tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
        tunnelHoldUpstreamInput(f.reverse, f.d);
        tunnelNextUpstreamPayload(f.prev, f.d, payload("old", 3, false, 0));
        tunnelCloseFrom(f.prev, f.d);
        twfRequire(! tunnelDispatchHasRunnableEntries(f.d) && ! tunnelCanSend(f.reverse, f.d, false),
                   "fixture did not park a sealed spare");
        initUser(&f);
        tunnelReleaseUpstreamInput(f.reverse, f.d);
    }
    else
    {
        f.prev->fnEstD = sealWithHandshake;
        tunnelDownstreamEst(f.prev, f.d);
        f.prev->fnEstD = twfPrevEst;
    }
    reverseserver_tstate_t *ts = tunnelGetState(f.reverse);
    twfRequire(lineIsAlive(f.u) && ! lineIsAlive(f.d) && ! f.activation_count &&
                   atomicLoad(&ts->workers[0].users.count) == 1 && ! atomicLoad(&ts->workers[0].reverse_links.count) &&
                   ! atomicLoad(&ts->workers[0].incoming),
               "withdrawn spare took the user or leaked its reservation");
    tunnelNextUpstreamPayload(f.next, f.u, payload("keep", 4, false, 0));
    twfReleaseObservedLine(f.d);
    f.d = createTcpLine(f.prev);
    tunnelNextUpstreamInit(f.prev, f.d);
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    settleReplay();
    twfRequire(f.activation_count == 1 && f.downstream_length == 4 && ! memcmp(f.downstream, "keep", 4) &&
                   ! f.upstream_length,
               "replacement lost activation order or inherited obsolete data");
    teardown(&f);
}

/* A relay can still owe an upload when both WW and ReverseServer see
 * empty queues. Release the first user's byte in its Finish callback. */
static input_result_t retainRelayByte(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (line != fixture->u)
    {
        tunnelNextUpstreamPayload(t, line, buf);
        return kInputReady;
    }
    twfRequire(sbufGetLength(buf) == 1 && ! fixture->relay_byte, "expected one final upload at the relay");
    sbufReadRangeToMemory(buf, &fixture->relay_byte, 1);
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void flushRelayByte(tunnel_t *t, line_t *line)
{
    if (line == fixture->u)
        tunnelNextUpstreamPayload(t, line, payload(&fixture->relay_byte, 1, false, 0));
}

typedef enum user_departure_e
{
    kIdleEOF,
    kIdleAbort,
    kSecondEOF,
    kUploadAtServer,
    kUploadInDispatch,
    kUploadAtRelay,
} user_departure_t;

static void testWithdrawnUser(bool relayed, user_departure_t scenario)
{
    twfSetCase(relayed ? "relay user leaves before matching" : "direct user leaves before matching");
    reverse_fixture_t f;
    setupUserPath(&f, relayed);
    if (scenario == kUploadAtRelay)
    {
        f.relay->fnPayloadU = retainRelayByte;
        f.relay->fnFinishU  = flushRelayByte;
    }
    tunnel_t  *receiver    = relayed ? f.relay : f.reverse;
    const bool owes_upload = scenario == kUploadAtServer || scenario == kUploadInDispatch || scenario == kUploadAtRelay;
    const bool second_eof  = scenario == kSecondEOF;
    // Both initial writes are in flight before the waiting hold arrives.
    wloopEnterOperation();
    initUser(&f);
    if (scenario == kUploadInDispatch)
        tunnelHoldUpstreamInput(receiver, f.u);
    if (owes_upload)
        tunnelNextUpstreamPayload(f.next, f.u, payload("A", 1, false, 0));
    f.second = createTcpLine(f.next);
    tunnelNextUpstreamInit(f.next, f.second);
    tunnelNextUpstreamPayload(f.next, f.second, payload("B", 1, false, 0));
    wloopLeaveOperation(f.env.loop);
    if (scenario == kUploadAtServer)
        requireOrdinaryPending(f.u, "A", 1);
    twfRequire(tunnelPayloadPending(f.u, true) == (scenario == kUploadInDispatch), "unexpected queued upload");

    // Let the handshake run before the first user's close reaches the server.
    const reverseserver_tstate_t       *ts     = tunnelGetState(f.reverse);
    const reverseserver_worker_state_t *worker = &ts->workers[0];
    wloopEnterOperation();
    if (scenario == kIdleAbort)
        tunnelFailLine(f.next, f.u);
    else
    {
        tunnelCloseAfterInput(f.next, f.u, false);
        twfRequire(tunnelOutputSealed(receiver, f.u, false) && tunnelCanSend(f.reverse, f.u, false) == relayed,
                   "EOF did not seal just the first edge");
    }
    twfRequire(atomicLoad(&worker->users.count) == 2 && worker->users.head && worker->users.head->line == f.u,
               "first user left the FIFO before the handshake");
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    if (second_eof)
        tunnelCloseAfterInput(f.next, f.second, false);
    wloopLeaveOperation(f.env.loop);
    if (scenario == kUploadInDispatch)
        tunnelReleaseUpstreamInput(receiver, f.u);
    settleReplay();

    twfRequire(f.activation_count == 1 && f.downstream_length == 1 && f.downstream[0] == (owes_upload ? 'A' : 'B'),
               "spare lost the earlier upload or missed the next waiting user");
    const bool finished = owes_upload || second_eof;
    twfRequire(! lineIsAlive(f.u) && f.u->aborting == (scenario == kIdleAbort) &&
                   lineIsAlive(f.second) == ! second_eof && lineIsAlive(f.d) == ! finished &&
                   f.prev_trace.prev_finish == finished,
               "wrong user or spare survived the first close");
    twfRequire(atomicLoad(&worker->users.count) == owes_upload && ! atomicLoad(&worker->reverse_links.count) &&
                   ! atomicLoad(&worker->incoming),
               "matching leaked a waiting half or transfer");
    if (! second_eof)
        tunnelCloseFrom(f.next, f.second);
    settleReplay();
    teardown(&f);
}

static void testTransferDuringUserClose(bool stop)
{
    twfSetCase("a pending user close keeps the incoming spare's claim until matching or Stop");
    reverse_fixture_t f;
    setupUserPath(&f, true);
    initUser(&f);
    f.second = createTcpLine(f.next);
    tunnelNextUpstreamInit(f.next, f.second);
    line_t *local = createTcpLine(f.prev);
    tunnelNextUpstreamInit(f.prev, local);

    // Model a companion just after it took the reservation in Init. A newer
    // local spare can move to another worker, but this companion cannot.
    reverseserver_tstate_t       *ts       = tunnelGetState(f.reverse);
    reverseserver_worker_state_t *worker   = &ts->workers[0];
    reverseserver_lstate_t       *incoming = lineGetState(f.d, f.reverse);
    incoming->migrated                     = true;
    atomicStore(&worker->incoming, 1);
    wloopEnterOperation();
    tunnelCloseAfterInput(f.next, f.u, false);
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    tunnelNextUpstreamPayload(f.prev, local, payload(handshake, sizeof(handshake), false, 0));
    wloopLeaveOperation(f.env.loop);
    twfRequire(! lineIsAlive(f.u) && ! f.activation_count && atomicLoad(&worker->incoming) == 1,
               "pending match released the incoming reservation early");
    if (stop)
        stopWorker(&f);
    else
        settleReplay();
    twfRequire(! atomicLoad(&worker->incoming) && ! atomicLoad(&worker->users.count),
               "retry left a transfer or user outstanding");
    if (stop)
        twfRequire(! f.activation_count && local->aborting && f.d->aborting && f.second->aborting,
                   "worker Stop activated a spare or failed to abort a pending match");
    else
    {
        twfRequire(f.activation_count == 1 && incoming->user_line == f.second &&
                       atomicLoad(&worker->reverse_links.count) == 1 && worker->reverse_links.head->line == local,
                   "local spare took the incoming companion's user");
        tunnelCloseFrom(f.prev, local);
        tunnelCloseFrom(f.next, f.second);
        settleReplay();
    }
    twfReleaseObservedLine(local);
    teardown(&f);
}

static void testActivationSettings(void)
{
    twfSetCase("strict activation range JSON validation");
    twf_worker_env_t env;
    twfWorkerEnvSetupWithBufferSizes(&env, 1024, 256, 96, 4096, 32768);
    const char *settings[] = {"{}",
                              "{\"activation-min-size\":4,\"activation-max-size\":4}",
                              "{\"activation-min-size\":65536,\"activation-max-size\":65536}",
                              "{\"activation-min-size\":3}",
                              "{\"activation-max-size\":65537}",
                              "{\"activation-min-size\":64.5}",
                              "{\"activation-max-size\":\"1024\"}",
                              "{\"activation-min-size\":1025}",
                              "{\"activation-max-size\":63}",
                              "{\"activation-min-size\":null}"};
    for (unsigned i = 0; i < sizeof(settings) / sizeof(settings[0]); ++i)
    {
        node_t node             = nodeReverseServerGet();
        node.node_settings_json = cJSON_Parse(settings[i]);
        tunnel_t *t             = reverseserverTunnelCreate(&node);
        twfRequire((t != NULL) == (i < 3), "activation range validation accepted/rejected the wrong configuration");
        if (t)
        {
            tunnel_t            *server  = pipetunnelGetChild(t);
            ww_startup_context_t startup = {0};
            wwStartupContextBegin(&startup);
            server->onPrepare(server);
            twfRequire(! wwStartupSucceeded(wwStartupContextEnd(&startup)),
                       "ReverseServer admitted a missing user Bridge");
            t->onDestroy(t, wwLifecycleProcessShutdown());
        }
        cJSON_Delete(node.node_settings_json);
        memoryFree(node.type);
    }
    twfWorkerEnvTeardown(&env);
}

static void testWaitingPause(void)
{
    twfSetCase("waiting sources pause after Est or a complete handshake");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    settleReplay();
    twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && tunnelConsumerPaused(f.next, f.u, true),
               "unpaired user was not paused after Est");
    teardown(&f);

    setup(&f);
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, 1, false, 0));
    settleReplay();
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && ! tunnelConsumerPaused(f.prev, f.d, true),
               "reverse source paused before the complete handshake");
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake + 1, 2, false, 0));
    settleReplay();
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && tunnelConsumerPaused(f.prev, f.d, true),
               "authenticated waiting reverse source was not paused");
    initUser(&f);
    settleReplay();
    twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && ! tunnelConsumerPaused(f.next, f.u, true),
               "pairing did not release the user waiting hold once");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && ! tunnelConsumerPaused(f.prev, f.d, true),
               "pairing did not release the reverse waiting hold once");
    twfRequire(f.activation_count == 1, "waiting hold blocked activation");
    teardown(&f);
}

static void admitSecondUserDuringReverseEst(tunnel_t *t, line_t *line)
{
    twfRequire(t == fixture->prev && line == fixture->d, "Est reached the wrong reverse link");
    tunnelNextUpstreamInit(fixture->second->creator, fixture->second);
}

static void secondUserPayloadDuringEst(tunnel_t *t, line_t *line)
{
    twfRequire(t == fixture->next && line == fixture->second, "unexpected user Est");
    tunnelNextUpstreamPayload(line->creator, line, payload("second", 6, false, 0));
}

static void testOldestUserFirst(bool nested_init, bool nested_payload)
{
    twfSetCase("oldest waiting user keeps priority through tail removal and nested Init or Payload");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("first", 5, false, 0));
    f.second = createTcpLine(f.next);

    if (nested_init)
    {
        f.prev->fnEstD = admitSecondUserDuringReverseEst;
        if (nested_payload)
            f.next->fnEstD = secondUserPayloadDuringEst;
    }
    else
    {
        line_t *departing = createTcpLine(f.next);
        tunnelNextUpstreamInit(departing->creator, departing);
        tunnelCloseFrom(departing->creator, departing);
        twfRequireLineStateZeroed(departing, f.reverse, "departing user remained linked");
        twfReleaseObservedLine(departing);
        tunnelNextUpstreamInit(f.second->creator, f.second);
    }

    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
    if (nested_init)
        tunnelDownstreamEst(f.prev, f.d);
    settleReplay();
    twfRequire(f.activation_count == 1 && f.downstream_length == 5 && memoryEqual(f.downstream, "first", 5),
               "a newer user took the oldest user's reverse link");
    twfRequire(lineIsAlive(f.second), "the second user closed while the first was pairing");
    const reverseserver_lstate_t   *second = lineGetState(f.second, f.reverse);
    const reverseserver_tstate_t   *ts     = tunnelGetState(f.reverse);
    const reverseserver_waitlist_t *users  = &ts->workers[0].users;
    twfRequire(users->head == second && users->tail == second && second->phase == kReverseHalfWaiting &&
                   tunnelConsumerPaused(f.next, f.second, true),
               "the second user should still be waiting");
    if (nested_payload)
        requireOrdinaryPending(f.second, "second", 6);

    tunnelCloseFrom(f.second->creator, f.second);
    twfRequire(users->head == NULL && users->tail == NULL, "empty waiting queue retained a user");
    twfRequireLineStateZeroed(f.second, f.reverse, "second user retained its place after Finish");
    teardown(&f);
}

static void testNewestReverseLinkFirst(void)
{
    twfSetCase("a new user gets the most recently authenticated spare");
    reverse_fixture_t f;
    setup(&f);
    const uint8_t older[] = {1, 2, 3, 'a'};
    const uint8_t newer[] = {1, 2, 3, 'b'};
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(older, sizeof(older), false, 0));
    f.second = createTcpLine(f.prev);
    tunnelNextUpstreamInit(f.second->creator, f.second);
    tunnelNextUpstreamPayload(f.second->creator, f.second, payload(newer, sizeof(newer), false, 0));
    initUser(&f);
    settleReplay();
    twfRequire(f.activation_count == 1 && f.upstream_length == 1 && f.upstream[0] == 'b',
               "newest reverse link did not serve the user");
    requireOrdinaryPending(f.d, "a", 1);
    tunnelCloseFrom(f.second->creator, f.second);
    twfRequire(! lineIsAlive(f.u) && lineIsAlive(f.d), "closing the new spare affected the wrong peer");
    teardown(&f);
}

static void pauseUserConsumerOnEst(tunnel_t *t, line_t *u)
{
    discard t;
    tunnelHoldPressure(u->creator, u, false);
}

static void testPendingBudget(bool user, bool entries, bool paired)
{
    twfSetCase("exact and overflow application byte/charge budgets while waiting or paired");
    reverse_fixture_t f;
    setup(&f);
    if (user)
        initUser(&f);
    else
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
    line_t        *line  = user ? f.u : f.d;
    const uint32_t count = 1;
    const uint32_t size  = entries ? 1 : kReverseServerPendingBytes;
    for (uint32_t i = 0; i < count; ++i)
    {
        sbuf_t *buf = entries ? twfTrackAcquired(sbufCreateWithPadding(8U * 1024U * 1024U - 128, 64))
                              : bufferpoolGetBestFit(f.env.pool, size, 96);
        memorySet(sbufGetMutablePtr(buf), 'x', size);
        sbufSetLength(buf, size);
        tunnelNextUpstreamPayload(line->creator, line, buf);
    }
    reverseserver_lstate_t *ls = lineGetState(line, f.reverse);
    twfRequire(lineIsAlive(line) && bufferqueueGetEntryCount(&ls->pending) == count &&
                   bufferqueueGetLength(&ls->pending) == (size_t) count * size,
               "retention refused its exact inclusive budget");
    if (paired)
    {
        if (user)
        {
            tunnelHoldPressure(f.d->creator, f.d, false);
            tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
        }
        else
        {
            f.next->fnEstD = pauseUserConsumerOnEst;
            initUser(&f);
        }
        settleReplay();
        twfRequire(f.activation_count == 1 && f.downstream_length == 0 && f.upstream_length == 0,
                   "paused startup backlog leaked into activation or replay");
    }
    for (unsigned i = 0; i < 3; ++i)
    {
        tunnelNextUpstreamPayload(line->creator, line, payload("", 0, false, 0));
    }
    twfRequire(lineIsAlive(line) && bufferqueueGetEntryCount(&ls->pending) == count,
               "empty application input consumed backlog entries");
    tunnelNextUpstreamPayload(line->creator, line, payload("x", 1, false, 0));
    twfRequire(! lineIsAlive(line), "retention accepted bytes or charge above its hard limit");
    if (paired)
        twfRequire(! lineIsAlive(f.u) && ! lineIsAlive(f.d), "paired budget refusal left a live half");
    teardown(&f);
}

static void testReplyDuringFinish(bool reader_closed)
{
    twfSetCase(reader_closed ? "ReverseServer preserves the final upload across a late reply"
                             : "ReverseServer enforces the reply budget while the reader is paused");
    reverse_fixture_t f;
    setup(&f);
    wloopEnterOperation();
    initUser(&f);
    tunnelHoldPressure(f.next, f.u, false);
    tunnelNextUpstreamPayload(f.next, f.u, payload("AB", 2, false, 0));
    wloopLeaveOperation(f.env.loop);
    requireOrdinaryPending(f.u, "AB", 2);

    // Both reply buffers are in flight before hold reaches the reverse source.
    // Removing the handshake leaves room for three more bytes in the FIFO.
    wloopEnterOperation();
    tunnelHoldPressure(f.prev, f.d, false);
    sbuf_t *first = bufferpoolGetBestFit(f.env.pool, kReverseServerPendingBytes, 96);
    memorySet(sbufGetMutablePtr(first), 'x', kReverseServerPendingBytes);
    memoryCopy(sbufGetMutablePtr(first), handshake, sizeof(handshake));
    sbufSetLength(first, kReverseServerPendingBytes);
    tunnelNextUpstreamPayload(f.prev, f.d, first);
    if (reader_closed)
    {
        // Keep Finish behind an earlier accepted upload until the late reply arrives.
        tunnelHoldUpstreamInput(f.reverse, f.u);
        tunnelNextUpstreamPayload(f.next, f.u, payload("", 0, false, 0));
        tunnelCloseFrom(f.next, f.u);
    }
    twfRequire(lineCanStartWork(f.u, f.reverse) && tunnelOutputSealed(f.reverse, f.u, false) == reader_closed,
               "expected the user slot to remain attached until Finish delivery");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && tunnelConsumerPaused(f.prev, f.d, true),
               "in-flight input lost the hold on the reverse source");
    tunnelNextUpstreamPayload(f.prev, f.d, payload("late", 4, false, 0));
    if (reader_closed)
        tunnelReleaseUpstreamInput(f.reverse, f.u);
    wloopLeaveOperation(f.env.loop);
    settleReplay();
    if (reader_closed)
    {
        twfRequire(! lineIsAlive(f.u) && lineIsAlive(f.d) && f.activation_count == 1 && ! f.downstream_length,
                   "obsolete reply aborted the upload or released the surviving consumer's hold");
        tunnelReleaseInput(f.prev, f.d, false);
        settleReplay();
        twfRequire(! lineIsAlive(f.d) && f.prev_trace.prev_finish == 1 && f.downstream_length == 2 &&
                       memoryEqual(f.downstream, "AB", 2) && ! f.upstream_length,
                   "late reply lost the ordered upload or reached the departed reader");
    }
    else
        twfRequire(f.u->aborting && f.d->aborting, "live reader's reply escaped the pending byte limit");
    teardown(&f);
}

static void testCombinedConsumerHolds(void)
{
    twfSetCase("pairing and one consumer release cannot clear another consumer's hold");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("user", 4, false, 0));
    tunnelHoldPressure(f.d->creator, f.d, false);
    tunnelHoldPressure(f.u->creator, f.u, false);
    const uint8_t initial[] = {1, 2, 3, 'p', 'e', 'e', 'r'};
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(initial, sizeof(initial), false, 0));
    settleReplay();
    twfRequire(f.activation_count == 1 && f.upstream_length == 0 && f.downstream_length == 0,
               "pairing released a paused application backlog");
    twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && tunnelConsumerPaused(f.next, f.u, true),
               "pairing sent a premature user release");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && tunnelConsumerPaused(f.prev, f.d, true),
               "pairing sent a premature reverse release");
    tunnelReleaseInput(f.d->creator, f.d, false);
    settleReplay();
    twfRequire(f.downstream_length == 4 && f.upstream_length == 0,
               "releasing one consumer restarted the opposite direction");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && tunnelConsumerPaused(f.prev, f.d, true),
               "reverse source resumed while the user consumer remained paused");
    tunnelReleaseInput(f.u->creator, f.u, false);
    settleReplay();
    twfRequire(f.upstream_length == 4 && memcmp(f.upstream, "peer", 4) == 0, "user release lost reverse backlog");
    twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && ! tunnelConsumerPaused(f.next, f.u, true),
               "user source was not resumed once");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && ! tunnelConsumerPaused(f.prev, f.d, true),
               "reverse source was not resumed once");
    teardown(&f);
}

static void resumeAfterBacklog(tunnel_t *t, line_t *u)
{
    reverse_fixture_t *f = fixture;
    twfRequire(t == f->next && u == f->u && f->downstream_length == 4 && memcmp(f->downstream, "head", 4) == 0,
               "source release overtook older application backlog");
    tunnelNextUpstreamPayload(u->creator, u, payload("after", 5, false, 0));
}

static void closeUser(tunnel_t *t, line_t *u)
{
    twfRequire(t == fixture->next && u == fixture->u, "user close used the wrong exact line");
    tunnelCloseFrom(u->creator, u);
}

static void closeOnUserRetry(tunnel_t *t, line_t *u)
{
    twfRequire(fixture->downstream_length == 4, "release close overtook older application data");
    closeUser(t, u);
}

/* The waiting notification may open a pair and finish it before returning.
 * A second connection of the same role as the departed sender then waits. */
static void closeFirstPairWhileMatching(tunnel_t *t, line_t *survivor)
{
    reverse_fixture_t *f = fixture;
    if (t == f->prev)
    {
        tunnelHoldPressure(survivor->creator, survivor, false);
        initUser(f);
        tunnelNextUpstreamPayload(f->u->creator, f->u, payload("first", 5, false, 0));
        postOwnerLoss(f->u);
        tunnelNextUpstreamInit(f->second->creator, f->second);
    }
    else
    {
        tunnelHoldPressure(survivor->creator, survivor, false);
        tunnelNextUpstreamPayload(f->d->creator, f->d, payload(handshake, sizeof(handshake), false, 0));
        tunnelNextUpstreamPayload(f->d->creator, f->d, payload("first", 5, false, 0));
        postOwnerLoss(f->d);
        tunnelNextUpstreamInit(f->second->creator, f->second);
        tunnelNextUpstreamPayload(f->second->creator, f->second, payload(handshake, sizeof(handshake), false, 0));
    }
}

static void testDrainingHalfCannotMatchAgain(bool reverse_survives, bool during_est)
{
    twfSetCase("a draining half must not match another connection after a nested Est");
    reverse_fixture_t f;
    setup(&f);
    f.second = createTcpLine(reverse_survives ? f.next : f.prev);
    if (reverse_survives)
    {
        f.prev->fnEstD = closeFirstPairWhileMatching;
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
        tunnelDownstreamEst(f.prev, f.d);
    }
    else
    {
        if (during_est)
            f.next->fnEstD = closeFirstPairWhileMatching;
        initUser(&f);
        if (! during_est)
        {
            f.next->fnEstD = closeFirstPairWhileMatching;
            tunnelDownstreamEst(f.next, f.u);
        }
    }
    settleReplay();
    reverseserver_tstate_t     *ts  = tunnelGetState(f.reverse);
    reverseserver_worker_state_t *worker = &ts->workers[0];
    twfRequire(atomicLoad(&worker->users.count) == (unsigned) reverse_survives &&
                   atomicLoad(&worker->reverse_links.count) == (unsigned) ! reverse_survives,
               "draining half consumed a second waiting connection");
    twfRequire(f.activation_count == (unsigned) reverse_survives && f.upstream_length == 0 && f.downstream_length == 0,
               "another connection received the first pair's bytes");
    if (reverse_survives)
        tunnelReleaseInput(f.d->creator, f.d, false);
    else
        tunnelReleaseInput(f.u->creator, f.u, false);
    settleReplay();
    twfRequire(f.upstream_length == (reverse_survives ? 0U : 5U) &&
                   f.downstream_length == (reverse_survives ? 5U : 0U) &&
                   memoryEqual(reverse_survives ? f.downstream : f.upstream, "first", 5) && ! lineIsAlive(f.u) &&
                   ! lineIsAlive(f.d) && lineIsAlive(f.second),
               "first pair did not deliver its bytes and Finish to its own receiver");
    tunnelCloseFrom(f.second->creator, f.second);
    twfRequire(atomicLoad(&worker->users.count) == 0 && atomicLoad(&worker->reverse_links.count) == 0,
               "waiting list retained a connection");
    teardown(&f);
}

static void testSourceRetryClose(void)
{
    twfSetCase("Finish during a producer retry closes the pair once");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.u->creator, f.u, payload("head", 4, false, 0));
    tunnelHoldPressure(f.d->creator, f.d, false);
    tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
    settleReplay();
    f.next->onRetryUpstream = closeOnUserRetry;
    twfRequire(tunnelWriteUpstream(f.next, f.u) == kTunnelFlowWaiting, "waiting upload had no pressure");
    tunnelReleaseInput(f.d->creator, f.d, false);
    settleReplay();
    twfRequire(! lineIsAlive(f.u) && ! lineIsAlive(f.d) && f.activation_count == 1 && f.prev_trace.prev_finish == 1 &&
                   f.next_trace.next_finish == 0,
               "release close left a live half or reflected Finish toward its sender");
    teardown(&f);
}

static void testSourceCallbackReentry(bool close)
{
    twfSetCase("a waiting owner can close on Est or submit new bytes on retry after replay");
    reverse_fixture_t f;
    setup(&f);
    if (close)
    {
        f.next->fnEstD = closeUser;
        initUser(&f);
        twfRequire(! lineIsAlive(f.u) && lineIsAlive(f.d) && f.activation_count == 0,
                   "owner close on Est paired or retained the user line");
    }
    else
    {
        initUser(&f);
        tunnelNextUpstreamPayload(f.u->creator, f.u, payload("head", 4, false, 0));
        tunnelHoldPressure(f.d->creator, f.d, false);
        tunnelNextUpstreamPayload(f.d->creator, f.d, payload(handshake, sizeof(handshake), false, 0));
        f.next->onRetryUpstream = resumeAfterBacklog;
        twfRequire(tunnelWriteUpstream(f.next, f.u) == kTunnelFlowWaiting, "startup upload had no pressure");
        tunnelReleaseInput(f.d->creator, f.d, false);
        settleReplay();
        twfRequire(f.activation_count == 1 && f.downstream_length == 9 && memcmp(f.downstream, "headafter", 9) == 0,
                   "reentrant source release reordered data or activation");
    }
    teardown(&f);
}

static void testCloseBeforeReplay(bool stop)
{
    twfSetCase(stop ? "ReverseServer Stop cancels admitted activation"
                    : "ReverseServer drain keeps an unsent activation ahead of accepted user data");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.next, f.u, payload("tail", 4, false, 0));
    tunnelHoldPressure(f.prev, f.d, false);
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    twfRequire(! f.activation_count && ! f.downstream_length, "activation nested in the matching input");
    if (stop)
    {
        stopWorker(&f);
        twfRequire(! f.activation_count && ! f.downstream_length && f.u->aborting && f.d->aborting,
                   "worker Stop replayed pending activation or failed to abort both halves");
    }
    else
    {
        tunnelCloseFrom(f.next, f.u);
        settleReplay();
        twfRequire(f.activation_count == 1 && ! f.downstream_length && ! lineIsAlive(f.u) && lineIsAlive(f.d),
                   "activation stalled behind pressure or the surviving output was lost");
        tunnelReleaseInput(f.prev, f.d, false);
        settleReplay();
        twfRequire(f.activation_count == 1 && f.downstream_length == 4 && memoryEqual(f.downstream, "tail", 4),
                   "detached replay lost bytes or repeated the activation");
    }
    twfRequire(! lineIsAlive(f.u) && ! lineIsAlive(f.d), "pair survived terminal replay");
    teardown(&f);
}

static void testPairedWakeDeadline(bool expired, bool matched)
{
    twfSetCase("ReverseServer checks the user's deadline at matching and activation");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.next, f.u, payload("A", 1, false, 0));
    if (matched)
        tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    // Keep Finish on the user line until the spare arrives or activation runs.
    tunnelHoldUpstreamInput(f.reverse, f.u);
    tunnelNextUpstreamPayload(f.next, f.u, payload("B", 1, false, 0));
    GSTATE.line_close_timeout_ms = 25;
    twfSetTimeMS(twfRealTimeMS());
    tunnelCloseFrom(f.next, f.u);
    twfRequire(! f.activation_count && lineHasCloseDeadline(f.u) && ! tunnelDispatchHasRunnableEntries(f.u),
               "user Finish did not park before activation");
    twfSetTimeMS(twfCloseDeadlineMS(f.u) - (expired ? 0 : 1));
    if (! matched)
        tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    settleReplay();
    if (expired)
        twfRequire(! f.activation_count && ! f.downstream_length && f.u->aborting && f.d->aborting == matched,
                   "expired user consumed a spare or activated a reverse transport");
    else
    {
        tunnelReleaseUpstreamInput(f.reverse, f.u);
        settleReplay();
        twfRequire(f.activation_count == 1 && f.downstream_length == 2 && memoryEqual(f.downstream, "AB", 2),
                   "parked Finish prevented an eligible activation or upload");
    }
    twfRequire(! lineIsAlive(f.u) && lineIsAlive(f.d) == (expired && ! matched),
               "only an unused spare should survive the user");
    teardown(&f);
    twfSetTimeMS(0);
}

static void testCanceledTransfers(void)
{
    twfSetCase("ReverseServer settles abandoned companions before and after Init");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    // One claim reached Init before its replay was canceled. The other
    // never left the receiving inbox. Only the first has a slot to close.
    reverseserver_tstate_t *ts    = tunnelGetState(f.reverse);
    reverseserver_lstate_t *spare = lineGetState(f.d, f.reverse);
    spare->migrated               = true;
    atomicStore(&ts->workers[0].incoming, 2);
    tunnelCloseFrom(f.prev, f.d);
    twfRequire(atomicLoad(&ts->workers[0].incoming) == 1 && lineIsAlive(f.u),
               "an opening companion did not return exactly its own claim");
    stopWorker(&f);
    twfRequire(! f.activation_count && f.u->aborting && ! lineIsAlive(f.u),
               "canceled migration paired or failed to abort its user");
    teardown(&f);
}

static void yieldActivationPause(reverse_fixture_t *f)
{
    for (unsigned i = 0; i < 80; ++i)
        tunnelDownstreamEst(f->prev, f->d);
    tunnelHoldPressure(f->prev, f->d, false);
}

static void testDelayedPressure(void)
{
    twfSetCase("ReverseServer activation waits for late consumer pressure before user replay");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.next, f.u, payload("head", 4, false, 0));
    f.on_activation = yieldActivationPause;
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.activation_count == 1 && lineRunnableEventCount(f.d) != 0 && f.downstream_length == 0,
               "activation released user output before yielded pressure");
    settleReplay();
    twfRequire(f.downstream_length == 0, "the source restarted while its consumer was held");
    tunnelReleaseInput(f.prev, f.d, false);
    settleReplay();
    twfRequire(f.downstream_length == 4 && memoryEqual(f.downstream, "head", 4), "resumed startup lost user payload");
    teardown(&f);
}

static void testParkedActivation(void)
{
    twfSetCase("ReverseServer keeps user data behind a parked activation without polling");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    tunnelNextUpstreamPayload(f.next, f.u, payload("head", 4, false, 0));
    tunnelNextUpstreamPayload(f.prev, f.d, payload(handshake, sizeof(handshake), false, 0));
    tunnelHoldDownstreamInput(f.prev, f.d);
    settleReplay();
    reverseserver_lstate_t *user = lineGetState(f.u, f.reverse);
    reverseserver_lstate_t *spare = lineGetState(f.d, f.reverse);
    twfRequire(! f.activation_count && ! f.downstream_length && ! tunnelPayloadPending(f.d, false) &&
                   spare->activation && tunnelNotifyPending(f.reverse, f.d, false, kNotifyGateOpen) &&
                   ! tunnelDispatchHasRunnableEntries(f.d) && bufferqueueGetEntryCount(&user->pending) == 1 &&
                   tunnelConsumerPaused(f.next, f.u, true),
               "parked activation advanced replay or released the user");
    tunnelReleaseDownstreamInput(f.prev, f.d);
    settleReplay();
    twfRequire(f.activation_count == 1 && f.downstream_length == 4 && memoryEqual(f.downstream, "head", 4) &&
                   ! tunnelConsumerPaused(f.next, f.u, true),
               "activation unblocked without restarting ordered delivery");
    teardown(&f);
}

static void blockAfterActivation(reverse_fixture_t *f)
{
    tunnelHoldDownstreamInput(f->prev, f->d);
}

static void testParkedDirection(void)
{
    twfSetCase("ReverseServer keeps one direction flowing while the other waits through source Finish");
    reverse_fixture_t f;
    setup(&f);
    initUser(&f);
    f.on_activation = blockAfterActivation;
    tunnelNextUpstreamPayload(f.next, f.u, payload("user", 4, false, 0));
    const uint8_t initial[] = {1, 2, 3, 'p', 'e', 'e', 'r'};
    tunnelNextUpstreamPayload(f.prev, f.d, payload(initial, sizeof(initial), false, 0));
    settleReplay();
    requireOrdinaryPending(f.u, "user", 4);
    twfRequire(f.activation_count == 1 && ! tunnelPayloadPending(f.d, false) && ! f.downstream_length &&
                   f.upstream_length == 4 && memoryEqual(f.upstream, "peer", 4),
               "parked upload blocked the response");
    twfRequire(stringCompare(f.prev_trace.seq, "e") == 0 && ! tunnelConsumerPaused(f.prev, f.d, true),
               "parked upload retained the reverse source hold");
    twfRequire(stringCompare(f.next_trace.seq, "E") == 0 && tunnelConsumerPaused(f.next, f.u, true),
               "parked upload released the user");
    tunnelCloseFrom(f.next, f.u);
    settleReplay();
    twfRequire(! lineIsAlive(f.u) && lineIsAlive(f.d) && ! f.downstream_length,
               "user Finish discarded its pending delivery");
    tunnelReleaseDownstreamInput(f.prev, f.d);
    settleReplay();
    twfRequire(! lineIsAlive(f.d) && f.downstream_length == 4 && memoryEqual(f.downstream, "user", 4),
               "surviving reverse transport closed before the upload");
    teardown(&f);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "random initialization failed");
    testWaitingPause();
    testCloseBeforeReplay(false);
    testCloseBeforeReplay(true);
    for (unsigned matched = 0; matched < 2; ++matched)
    {
        testPairedWakeDeadline(false, matched != 0);
        testPairedWakeDeadline(true, matched != 0);
    }
    testCanceledTransfers();
    testDelayedPressure();
    testParkedActivation();
    testParkedDirection();
    testOldestUserFirst(false, false);
    testOldestUserFirst(true, false);
    testOldestUserFirst(true, true);
    testNewestReverseLinkFirst();
    testDrainingHalfCannotMatchAgain(true, false);
    testDrainingHalfCannotMatchAgain(false, false);
    testDrainingHalfCannotMatchAgain(false, true);
    testCombinedConsumerHolds();
    testReplyDuringFinish(false);
    testReplyDuringFinish(true);
    testSourceCallbackReentry(false);
    testSourceCallbackReentry(true);
    testSourceRetryClose();
    for (unsigned from_user = 0; from_user < 2; ++from_user)
        for (close_case_t scenario = kCloseAfterResume; scenario <= kCloseOnWorkerStop; ++scenario)
            testPairedClose(from_user != 0, WW_HAVE_SPLICE && scenario == kCloseAfterResume, scenario);
    for (unsigned user = 0; user < 2; ++user)
        for (unsigned entries = 0; entries < 2; ++entries)
            for (unsigned paired = 0; paired < 2; ++paired)
                testPendingBudget(user != 0, entries != 0, paired != 0);
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        for (unsigned local_first = 0; local_first < 2; ++local_first)
        {
            testPairing(local_first != 0, splice != 0, false);
            testPairing(local_first != 0, splice != 0, true);
            testSilentPairing(local_first != 0, splice != 0, false);
            testSilentPairing(local_first != 0, splice != 0, true);
        }
        for (unsigned mode = 0; mode < 4; ++mode)
            testUnpairedClose(splice != 0, mode);
        for (uint32_t mismatch_offset = 0; mismatch_offset < sizeof(handshake); ++mismatch_offset)
            testFragmentedHandshakeRejection(splice != 0, mismatch_offset);
        const uint32_t sizes[] = {kReverseActivationHeaderSize, 64, kReverseActivationMaxSize};
        for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        {
            testPausedActivation(false, splice != 0, sizes[i]);
            testPausedActivation(true, splice != 0, sizes[i]);
        }
        testActivationReentry(splice != 0, false);
        testActivationReentry(splice != 0, true);
    }
    testActivationEstReentry(false);
    testActivationEstReentry(true);
    testActivationSettings();
    testWithdrawnSpare(false);
    testWithdrawnSpare(true);
    for (unsigned relayed = 0; relayed < 2; ++relayed)
        for (user_departure_t scenario = kIdleEOF; scenario <= kUploadInDispatch; ++scenario)
            testWithdrawnUser(relayed != 0, scenario);
    testWithdrawnUser(true, kUploadAtRelay);
    testTransferDuringUserClose(false);
    testTransferDuringUserClose(true);
    node_t node = nodeReverseServerGet();
    twfRequire(node.flags == kNodeFlagSupportsSplice, "ReverseServer lost splice capability");
    memoryFree(node.type);
    frandThreadCleanup();
    frandGlobalCleanup();
    puts("ReverseServer ordinary/splice tests passed");
    return 0;
}
