/*
 * Covers: deferred next Init, early pressure and queued startup ownership.
 * Setup: Existing worker/line and buffer-ledger fixture; the previous mock owns
 * the normal line, while the gate and next mock borrow it. An observation
 * reference permits assertions after the owner closes the line.
 * Cases: line ordering, nested input from Init/Pause/Payload, latest early pressure, repeated
 * open signals, direct open input, large and empty queued inputs, nullable first input,
 * and Init/Pause/Payload closing either local state or the whole line.
 * CTest: waterwall.next_init_gate_unit
 */
#include "NextInitGate/next_init_gate.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "tunnel_admission.h"

typedef struct gate_state_s
{
    tunnel_t        *owner;
    next_init_gate_t gate;
} gate_state_t;

static char   trace[32];
static size_t trace_length;
static void (*pause_hook)(est_fixture_t *, line_t *);

static gate_state_t *gateState(est_fixture_t *f)
{
    return lineGetState(f->line, f->node);
}

static void event(char value)
{
    twfRequire(trace_length + 1 < sizeof(trace), "startup trace overflow");
    trace[trace_length++] = value;
    trace[trace_length]   = '\0';
}

static void retire(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard       reason;
    gate_state_t *state = lineGetState(l, t);
    twfRequire(state->owner == t, "gate retired twice");
    lineZeroState(state, sizeof(*state));
}

static void handOff(tunnel_t *t, line_t *l)
{
    tunnelMakeTransparent(t, l);
}

static void gateInit(tunnel_t *t, line_t *l)
{
    gate_state_t *state = lineGetState(l, t);
    state->owner        = t;
}

static bool handoff_after_open;

static void gatePayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    gate_state_t *state = lineGetState(l, t);
    if (state->gate.opened)
    {
        tunnelNextUpstreamPayload(t, l, buf);
        return;
    }
    if (sbufGetLength(buf) == 0)
    {
        lineReuseBuffer(l, buf);
        buf = NULL;
    }
    nextinitgateOpen(&state->gate, t, l, buf);
    if (handoff_after_open)
        tunnelMakeTransparent(t, l);
}

static void gatePause(tunnel_t *t, line_t *l)
{
    gate_state_t *state = lineGetState(l, t);
    if (nextinitgateSignal(&state->gate, true))
        tunnelNextUpstreamPause(t, l);
}

static void gateResume(tunnel_t *t, line_t *l)
{
    gate_state_t *state = lineGetState(l, t);
    if (nextinitgateSignal(&state->gate, false))
        tunnelNextUpstreamResume(t, l);
}

static void signalGate(est_fixture_t *f, bool paused)
{
    if (paused)
        tunnelUpstreamPause(f->node, f->line);
    else
        tunnelUpstreamResume(f->node, f->line);
}

static void submit(est_fixture_t *f, const char *bytes)
{
    tunnelUpstreamPayload(f->node, f->line, estBytes(f->line, bytes, strlen(bytes)));
}

static void paused(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    twfRequire(f->init_count == 1, "Pause reached next before its Init");
    twfRequire(! gateState(f)->gate.pause_latched, "pending Pause was not cleared before callback");
    event('U');
    if (pause_hook != NULL)
        pause_hook(f, l);
}

static void resumed(tunnel_t *t, line_t *l)
{
    discard        l;
    est_fixture_t *f = estContext(t);
    twfRequire(f->init_count == 1, "Resume reached next before its Init");
    twfRequire(! gateState(f)->gate.pause_latched, "Resume retained an obsolete early Pause");
    event('R');
}

static void initialized(est_fixture_t *f, line_t *l)
{
    twfRequire(gateState(f)->gate.opened, "startup not published before Init");
    twfRequire(twfLineRefCount(l) == 2, "startup took a redundant line reference");
    event('I');
}

static void payload(est_fixture_t *f, line_t *l)
{
    discard l;
    twfRequire(f->init_count == 1, "payload reached next without exactly one Init");
    event((char) f->up[f->up_len - 1]);
}

static void setup(est_fixture_t *f)
{
    estFixtureSetup(f, 0, sizeof(gate_state_t));
    f->node->fnInitU    = gateInit;
    f->node->fnPayloadU = gatePayload;
    f->node->onLineCleanup = retire;
    f->node->fnPauseU   = gatePause;
    f->node->fnResumeU  = gateResume;
    tunnelNextUpstreamInit(f->prev, f->line);
    twfRequire(! gateState(f)->gate.opened, "new gate is not waiting for next Init");
    handoff_after_open = false;
    f->on_init         = initialized;
    f->on_up           = payload;
    f->next->fnPauseU  = paused;
    f->next->fnResumeU = resumed;
    trace_length       = 0;
    trace[0]           = '\0';
    pause_hook         = NULL;
}

static void teardown(est_fixture_t *f)
{
    if (lineIsAlive(f->line))
        tunnelCloseFrom(f->prev, f->line);
    twfRequireLineStateZeroed(f->line, f->node, "gate state survived cleanup");
    twfRequire(twfWorkerRunnableCount(&f->env) == 0, "startup retained queued work");
    estFixtureDestroy(f);
}

static void openReady(est_fixture_t *f, const char *first)
{
    const uint32_t refs = twfLineRefCount(f->line);
    submit(f, first == NULL ? "" : first);
    twfRequire(gateState(f)->gate.opened && f->init_count == 1 && lineRunnableEventCount(f->line) == 0,
               "startup did not initialize next exactly once or left pending input");
    twfRequire(twfLineRefCount(f->line) == refs, "startup leaked a line reference");
}

static void nestedInit(est_fixture_t *f, line_t *l)
{
    initialized(f, l);
    submit(f, "B");
}

static void nestedPause(est_fixture_t *f, line_t *l)
{
    discard l;
    submit(f, "C");
}

static void nestedPayload(est_fixture_t *f, line_t *l)
{
    payload(f, l);
    if (f->up_len == 1)
        submit(f, "D");
    else if (f->up_len == 2)
        submit(f, "E");
}

static void testNestedOrder(void)
{
    est_fixture_t f;
    setup(&f);
    f.on_init  = nestedInit;
    f.on_up    = nestedPayload;
    pause_hook = nestedPause;
    signalGate(&f, true);
    signalGate(&f, true);
    twfRequire(trace_length == 0, "waiting gate called its uninitialized next");
    openReady(&f, "A");
    twfRequire(stringCompare(trace, "IUABCDE") == 0 && memoryCompare(f.up, "ABCDE", 5) == 0,
               "nested Init/Pause/Payload input violated startup FIFO order");
    f.on_up    = payload;
    pause_hook = NULL;
    signalGate(&f, true);
    signalGate(&f, true);
    signalGate(&f, false);
    signalGate(&f, false);
    submit(&f, "F");
    twfRequire(stringCompare(trace, "IUABCDEUURRF") == 0 && f.init_count == 1,
               "open gate suppressed repeated signals or restarted next");
    teardown(&f);
}

static bool pause_in_init;
static void signalInInit(est_fixture_t *f, line_t *l)
{
    initialized(f, l);
    signalGate(f, pause_in_init);
}

static void testLatestPressureAndNullFirst(void)
{
    next_init_gate_t gate = {0};
    twfRequire(! nextinitgateSignal(&gate, true) && gate.pause_latched && ! nextinitgateSignal(&gate, false) &&
                   ! gate.pause_latched,
               "early Resume did not cancel Pause");
    for (unsigned scenario = 0; scenario < 4; ++scenario)
    {
        est_fixture_t f;
        setup(&f);
        signalGate(&f, true);
        signalGate(&f, true);
        if (scenario == 0)
            signalGate(&f, false);
        else if (scenario < 3)
        {
            pause_in_init = scenario == 2;
            f.on_init     = signalInInit;
        }
        openReady(&f, scenario == 3 ? NULL : "A");
        const char *expected[] = {"IA", "IUAR", "IUAU", "IU"};
        twfRequire(stringCompare(trace, expected[scenario]) == 0, "startup replayed stale or duplicate pressure");
        teardown(&f);
    }
}

static void testWithdrawnPressure(void)
{
    est_fixture_t f;
    setup(&f);
    signalGate(&f, true);
    tunnelBlockUpstreamPayload(f.node, f.line);
    submit(&f, "A");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(! gateState(&f)->gate.pause_latched && ! f.init_count && ! f.up_finish_count,
               "withdrawal failed to clear saved pressure or opened the fresh slot");
    f.on_init = NULL;
    tunnelUnblockUpstreamPayload(f.node, f.line);
    twfRequire(stringCompare(trace, "A") == 0 && f.init_count == 1 && f.up_finish_count == 1 && ! lineIsAlive(f.line),
               "early Finish lost its original input or sent stale pressure");
    teardown(&f);
}

static unsigned received;
enum
{
    kLargePayload = 1024 * 1024
};

static void enqueueLarge(est_fixture_t *f, line_t *l)
{
    sbuf_t *body = bufferpoolGetBestFit(lineGetBufferPool(l), kLargePayload, 16);
    sbufSetLength(body, kLargePayload);
    sbuf_t *empty = twfTrackAcquired(sbufCreateWithPadding(6U * 1024U * 1024U, 64));
    sbufSetLength(empty, 0);
    twfRequire(tunnelSubmitPayload(f->prev, l, true, body, NULL, NULL) == kTunnelPayloadQueued &&
                   tunnelSubmitPayload(f->prev, l, true, empty, NULL, NULL) == kTunnelPayloadQueued,
               "large or empty input failed to queue behind the gate");
}

static void largeSink(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const size_t lengths[] = {1, kLargePayload, 0, kLargePayload, 0};
    twfRequire(received < ARRAY_SIZE(lengths) && sbufGetLength(buf) == lengths[received],
               "nested startup delivery changed order");
    ++received;
    lineReuseBuffer(l, buf);
    if (received == 3)
        enqueueLarge(estContext(t), l);
}

static void testAdmissionOwnership(void)
{
    for (unsigned handoff = 0; handoff < 2; ++handoff)
    {
        est_fixture_t f;
        setup(&f);
        f.on_init          = enqueueLarge;
        f.next->fnPayloadU = largeSink;
        handoff_after_open = handoff;
        received           = 0;
        submit(&f, "A");
        twfRequire(received == 4 && wloopDeferPending(&f.env.worker.dispatch.wake),
                   "the byte quantum did not preserve the final empty write");
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(received == 5 && lineIsAlive(f.line) && tunnelIsTransparentForLine(f.node, f.line) == handoff,
                   "queued startup inputs were lost or closed the gate");
        teardown(&f);
    }
}

static unsigned close_at;
static bool     close_owner;

static void closeHere(est_fixture_t *f, unsigned point)
{
    if (point != close_at)
        return;
    /* We are in the next endpoint's handler. Exercise both its local loss
     * and a real nested handoff that clears only the gate's protocol slot. */
    if (close_owner)
        tunnelCloseFrom(f->next, f->line);
    else
        tunnelUpstreamResume(f->node, f->line);
}

static void closingInit(est_fixture_t *f, line_t *l)
{
    nestedInit(f, l);
    closeHere(f, 0);
}

static void closingPause(est_fixture_t *f, line_t *l)
{
    nestedPause(f, l);
    closeHere(f, 1);
}

static void closingPayload(est_fixture_t *f, line_t *l)
{
    payload(f, l);
    closeHere(f, 2);
}

static void testCallbackRetirement(void)
{
    enum
    {
        kLaterHandoff,
        kReceiverClose,
        kReceiverCloseAndHandoff
    };
    for (unsigned point = 0; point < 3; ++point)
        for (unsigned mode = kLaterHandoff; mode <= kReceiverCloseAndHandoff; ++mode)
        {
            est_fixture_t f;
            setup(&f);
            close_at           = point;
            close_owner        = mode != kLaterHandoff;
            handoff_after_open = mode == kReceiverCloseAndHandoff;
            f.on_init   = closingInit;
            f.on_up     = closingPayload;
            pause_hook  = closingPause;
            signalGate(&f, true);
            f.node->fnResumeU = handOff;
            submit(&f, "A");
            // The fixture's independent observation reference permits these postconditions.
            twfRequire(lineIsAlive(f.line) == ! close_owner && twfLineRefCount(f.line) == (close_owner ? 1U : 2U),
                       "startup changed line ownership or leaked its reference after retirement");
            twfRequire(f.down_finish_count == (unsigned) close_owner && f.up_finish_count == 0 &&
                           (close_owner || tunnelIsTransparentForLine(f.node, f.line)),
                       "lost Finish or handoff during the startup callback");
            const char *expected[] = {"I", "IU", "IUA"};
            /* In case 2 each body submits Resume. The first performs the
             * handoff and the other two reach the forwarding default. */
            twfRequireEqualText(trace,
                                close_owner  ? expected[point]
                                : point == 2 ? "IUABCRR"
                                             : "IUABC",
                                "startup forwarded after retirement or lost a signal after handoff");
            twfRequire(f.up_len == (close_owner ? (point == 2 ? 1U : 0U) : 3U),
                       "startup called next after callback retirement");
            twfRequireLineStateZeroed(f.line, f.node, "startup touched retired state after callback");
            twfRequireNoLeakedBuffers();
            teardown(&f);
        }
}

int main(void)
{
    TEST_RUN_CASE(testNestedOrder);
    TEST_RUN_CASE(testLatestPressureAndNullFirst);
    TEST_RUN_CASE(testWithdrawnPressure);
    TEST_RUN_CASE(testAdmissionOwnership);
    TEST_RUN_CASE(testCallbackRetirement);
    puts("next_init_gate_test: all cases passed");
    return 0;
}
