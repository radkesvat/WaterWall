/*
 * Covers: managed normal lines on one event worker, including upstream Init, downstream Est
 * and reversals of Payload and Finish. A -> B -> C -> D -> E uses indexed slots
 * and line pools. Calls to another line in either direction wait until the
 * current traversal returns. Self and ancestor calls wait for their own slot.
 * Also exercises transparent forwarding, protected cleanup, a large backlog, yield,
 * packet ordering, per-worker packet limits, checksum intent and drain.
 * Checks: brackets mark an active frame, lowercase letters record events
 * at their destinations, and capital letters identify recipients of Finish.
 * CTest: waterwall.tunnel_dispatch_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch_internal.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"

enum
{
    kA,
    kB,
    kC,
    kD,
    kE,
    kCount
};

static tunnel_t   *path[kCount];
static twf_trace_t events;
static line_t     *other_line;
static line_t     *outer_line;

static void attach(tunnel_t *t, line_t *l)
{
    twfRequire(lineCanStartWork(l, t), "participant missing at Init entry");
    twfRequireLineStateZeroed(l, t, "duplicate Init or stale line state");
    *(uint8_t *) lineGetState(l, t) = 1;
}

static twf_trace_t abort_order;
static void        cleanupWithCompanion(tunnel_t *t, line_t *l);

typedef struct
{
    uint8_t attached;
    bool    record;
    bool    companion;
} dispatch_state_t;

static void cleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    dispatch_state_t *state = lineGetState(l, t);
    twfRequire((reason == kLineCleanupAbort) == l->aborting, "incorrect cleanup reason");
    if (reason == kLineCleanupAbort)
        for (unsigned i = 0; i < kCount; ++i)
            if (path[i] == t)
                twfRecord(&abort_order, (char) ('A' + i));
    if (state->record)
        twfRecord(&events, 'k');
    if (state->companion)
        cleanupWithCompanion(t, l);

    twfRequire(lineIsAlive(l) && lineTunnelIsAttached(l, t) && *(uint8_t *) lineGetState(l, t) == 1,
               "cleanup without a live local slot");
    twfRequire(! lineCanStartWork(l, t), "protocol admission remained open during cleanup");
    lineZeroState(lineGetState(l, t), t->lstate_size);
}

static void closeHere(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

static void makeTransparent(tunnel_t *t, line_t *l)
{
    tunnelMakeTransparent(t, l);
}

static void checkTransparent(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t) && ! tunnelIsEnabledForLine(t, l) && tunnelIsTransparentForLine(t, l) &&
                   ! lineCanStartWork(l, t),
               "transparent forwarding lost its slot or retained protocol admission");
    twfRequireLineStateZeroed(l, t, "transparent relay retained protocol state");
}

static void checkFresh(tunnel_t *t, line_t *l)
{
    twfRequire(! lineTunnelIsAttached(l, t) && tunnelIsEnabledForLine(t, l), "unused slot lost its fresh state");
}

static void checkDispatchClear(tunnel_t *t, line_t *line)
{
    static const uint8_t zero[sizeof(line_dispatch_slot_t)] = {0};
    twfRequire(! memcmp(dispatchSlot(line, t), zero, sizeof(zero)), "idle slot retained dispatch state");
}

static void checkRetired(tunnel_t *t, line_t *l)
{
    twfRequire(! lineTunnelIsAttached(l, t) && ! tunnelIsEnabledForLine(t, l), "retired slot became eligible again");
}

static void checkProtectedState(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t) && tunnelIsEnabledForLine(t, l) && *(uint8_t *) lineGetState(l, t) == 1,
               "the caller's slot was destroyed before its callback returned");
}

static line_t *createLine(tunnel_t *owner)
{
    line_t *l = twfObservedLine(owner);
    for (unsigned i = 0; i < kCount; ++i)
    {
        twfRequire(tunnelIsEnabledForLine(path[i], l), "pooled line retained a disabled protocol");
        twfRequire(lineTunnelIsAttached(l, path[i]) == (path[i] == owner), "unexpected participant before Init");
    }
    attach(owner, l);
    return l;
}

static void checkDeath(line_t *l)
{
    for (unsigned i = 0; i < kCount; ++i)
        twfRequire(! tunnelIsTransparentForLine(path[i], l), "transparent forwarding survived close");
    twfReleaseObservedLine(l);
    twfRequireNoLeakedBuffers();
}

static void initUp(tunnel_t *t, line_t *l)
{
    attach(t, l);
    if (t->next != NULL)
        tunnelNextUpstreamInit(t, l);
}

static void recordOtherInit(tunnel_t *t, line_t *l)
{
    twfRequire(l == other_line, "companion Init changed lines");
    attach(t, l);
    twfRecord(&events, 'i');
}

static void recordFinish(tunnel_t *t, line_t *l)
{
    twfRequire(lineIsAlive(l) && lineTunnelIsAttached(l, t), "Finish reached a detached slot");
    twfRequire(! l->aborting && ! lineCanStartWork(l, t), "Finish ran after Abort or admitted new work");
    checkProtectedState(t, l);
    for (unsigned i = 0; i < kCount; ++i)
        if (path[i] == t)
            twfRecord(&events, (char) ('A' + i));
}

static void finishUp(tunnel_t *t, line_t *l)
{
    twfRequire(t != l->creator, "creator received upstream Finish");
    recordFinish(t, l);
}

static void finishDown(tunnel_t *t, line_t *l)
{
    recordFinish(t, l);
}

static sbuf_t *payload(line_t *l, char byte)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = (uint8_t) byte;
    return buf;
}

static char consume(line_t *l, sbuf_t *buf)
{
    twfRequireEqualU32(sbufGetLength(buf), 1, "payload length changed");
    char byte = *(const char *) sbufGetRawPtr(buf);
    lineReuseBuffer(l, buf);
    twfRecord(&events, byte);
    return byte;
}

static input_result_t reflectDown(tunnel_t *t, line_t *l, input_t *input)
{
    tunnelPrevDownstreamPayload(t, l, inputTake(input));
    return kInputReady;
}

static input_result_t reflectUp(tunnel_t *t, line_t *l, input_t *input)
{
    tunnelNextUpstreamPayload(t, l, inputTake(input));
    return kInputReady;
}

static input_result_t payloadDown(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(lineTunnelIsAttached(l, t) && *(uint8_t *) lineGetState(l, t), "payload reached a retired slot");
    if (t->prev != NULL)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return kInputReady;
    }
    if (consume(l, buf) == 'a')
    {
        tunnelNextUpstreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, path[kB]) && lineRunnableEventCount(other_line) == 1,
                   "the idle companion's upstream Init interrupted the downstream payload");
        tunnelNextUpstreamPayload(t, l, payload(l, 'x'));
    }
    return kInputReady;
}

static input_result_t observeUp(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecord(&events, '[');
    tunnelNextUpstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
    return kInputReady;
}

static void estDown(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t), "Est reached a retired slot");
    twfRecord(&events, 'e');
}

static void respondWithBuffer(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (consume(l, buf) != 'q')
        return;

    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'p'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'a'));
    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'b'));
}

static input_result_t respond(tunnel_t *t, line_t *l, input_t *input)
{
    respondWithBuffer(t, l, inputTake(input));
    return kInputReady;
}

static void caseFifo(void)
{
    twfSetCase("an idle companion takes a turn between same-line reversals");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    other_line        = createLine(path[kA]);
    path[kE]->fnInitU = recordOtherInit;
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'q'));
    // The companion rotates ahead of the second Est. Same-line b stays ahead of x.
    twfRequireEqualText(events.seq, "[q]epaieb[x]", "wrong companion Init or same-line reversal order");
    path[kE]->fnInitU = initUp;
    closeHere(path[kE], other_line);
    checkDeath(other_line);
    other_line = NULL;
    twfRequire(lineCanStartWork(l, path[kA]), "closing a separate line closed the original");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[q]epaieb[x]DCBABCDE", "Finish reflected or skipped a live participant");
    checkDeath(l);
}

static bool request_close;
static bool replay_request;

static void markCleanup(tunnel_t *t, line_t *line)
{
    dispatch_state_t *state = lineGetState(line, t);
    state->record           = true;
}

static void retireB(tunnel_t *t, line_t *line)
{
    markCleanup(t, line);
    if (request_close)
    {
        tunnelMakeTransparent(t, line);
        tunnelCloseFrom(t, line);
        tunnelMakeTransparent(t, line);
        tunnelCloseFrom(t, line);
    }
    else
    {
        tunnelMakeTransparent(t, line);
        tunnelMakeTransparent(t, line);
    }
    checkProtectedState(t, line);
    twfRequire(! lineCanStartWork(line, t), "pending cleanup admitted independent work");
}

static void retireFromCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(l == other_line && outer_line->lifetime_holds == 0, "companion entered the original traversal");
    twfRecord(&events, 'b');
    retireB(t, outer_line);
    twfRequire(lineRunnableEventCount(outer_line) == 1 && lineCanStartWork(l, t),
               "repeated requests did not share one cleanup or disabled the companion");
}

static input_result_t signalCompanion(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(l == outer_line, "request reached the wrong C");
    if (sbufGetRawPtr(buf)[0] != '!')
    {
        tunnelNextUpstreamPayload(t, l, buf);
        return kInputReady;
    }
    lineReuseBuffer(l, buf);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'p'));
    tunnelPrevDownstreamEst(t, other_line);
    twfRequire(lineRunnableEventCount(other_line) == 2, "one direction entered the idle companion");
    return kInputReady;
}

static void replayBeforeSendingWithBuffer(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (sbufGetRawPtr(buf)[0] == '!')
    {
        tunnelNextUpstreamPayload(t, l, buf);
        return;
    }
    twfRecord(&events, '[');
    if (replay_request)
        tunnelUpstreamPayload(t, l, payload(l, '!'));
    else
        tunnelNextUpstreamPayload(t, l, payload(l, '!'));
    checkProtectedState(t, l);
    twfRequire(lineCanStartWork(l, t), "a submitted request closed admission before delivery");
    if (replay_request)
        twfRequire(lineRunnableEventCount(l) == 1, "self-delivery entered its busy receiver");
    tunnelNextUpstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
}

static input_result_t replayBeforeSending(tunnel_t *t, line_t *l, input_t *input)
{
    replayBeforeSendingWithBuffer(t, l, inputTake(input));
    return kInputReady;
}

static void checkRetiredB(void)
{
    if (! request_close)
    {
        checkTransparent(path[kB], outer_line);
        closeHere(path[kA], outer_line);
    }
    checkDeath(outer_line);
    outer_line = NULL;
}

/* B(x) optionally replays a request on this same slot. C submits in both
 * directions to an idle L2. Only after x can B on L2 request cleanup on L1. */
static void caseCrossLine(void)
{
    twfSetCase("a companion cannot intervene during a direct or replayed request");
    path[kB]->fnPayloadU = replayBeforeSending;
    path[kB]->fnEstD     = retireFromCompanion;
    path[kC]->fnPayloadU = signalCompanion;
    for (unsigned i = 0; i < 4; ++i)
    {
        events         = (twf_trace_t) {0};
        request_close  = (i & 1) != 0;
        replay_request = (i & 2) != 0;
        outer_line     = createLine(path[kA]);
        other_line     = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnelNextUpstreamInit(path[kA], other_line);
        tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequireEqualText(
            events.seq, request_close ? "[x]pbkCDEA" : "[x]pbk", "companion ran early, dropped x or repeated cleanup");
        checkRetiredB();
        closeHere(path[kA], other_line);
        checkDeath(other_line);
        other_line = NULL;
    }
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t nestedRetirement(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (sbufGetRawPtr(buf)[0] != '!')
    {
        replayBeforeSendingWithBuffer(t, l, buf);
        return kInputReady;
    }
    lineReuseBuffer(l, buf);
    twfRequire(l == outer_line && l->lifetime_holds == 1, "self-directed Payload nested inside Payload");
    markCleanup(t, l);
    if (request_close)
        tunnelCloseFrom(t, l);
    else
        tunnelMakeTransparent(t, l);
    return kInputReady;
}

static void caseNestedTransition(void)
{
    twfSetCase("self-delivery requests close or transparency after the Payload returns");
    path[kB]->fnPayloadU = nestedRetirement;
    replay_request       = true;
    for (unsigned i = 0; i < 2; ++i)
    {
        events        = (twf_trace_t) {0};
        request_close = i != 0;
        outer_line    = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequireEqualText(events.seq, request_close ? "[x]kCDEA" : "[x]k", "cleanup interrupted B's outer handler");
        checkRetiredB();
    }
    path[kB]->fnPayloadU = observeUp;
}

static bool close_during_cleanup;

static void replyDuringCleanup(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    if (! close_during_cleanup)
        tunnelPrevDownstreamPayload(t, outer_line, payload(outer_line, 'x'));
}

static void cleanupWithCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(! lineCanStartWork(l, t), "cleanup admitted independent work before calling out");
    twfRecord(&events, '[');
    tunnelUpstreamInit(t, other_line);
    if (close_during_cleanup)
        tunnelCloseFrom(t, l);
    checkProtectedState(t, l);
    twfRequire(! lineTunnelIsAttached(other_line, t) && lineRunnableEventCount(other_line) == 1,
               "a companion interrupted independent cleanup");
    twfRecord(&events, ']');
}

static void caseIndependentCleanup(void)
{
    twfSetCase("independent cleanup queues companion work and permits a single close upgrade");
    for (unsigned close_requested = 0; close_requested < 2; ++close_requested)
    {
        events            = (twf_trace_t) {0};
        outer_line        = createLine(path[kA]);
        other_line        = createLine(path[kA]);
        path[kC]->fnInitU = attach;
        tunnelNextUpstreamInit(path[kA], outer_line);
        path[kC]->fnInitU                                                    = replyDuringCleanup;
        close_during_cleanup                                                 = close_requested != 0;
        ((dispatch_state_t *) lineGetState(outer_line, path[kB]))->companion = true;
        tunnelMakeTransparent(path[kB], outer_line);
        if (close_during_cleanup)
            twfRequireEqualText(events.seq, "[]CAi", "competing close failed to retire B before the companion");
        else
        {
            twfRequireEqualText(events.seq, "[]ix", "the reply did not cross the transparent slot after cleanup");
            checkTransparent(path[kB], outer_line);
            closeHere(path[kA], outer_line);
        }
        checkDeath(outer_line);
        closeHere(path[kA], other_line);
        checkDeath(other_line);
        outer_line = other_line = NULL;
        path[kC]->fnInitU       = initUp;
    }
}

/* D's reply is waiting for C when C submits its header for B. C must
 * queue the reply behind its header without entering B in the middle. */
static input_result_t sendHeader(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelNextUpstreamPayload(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    return kInputReady;
}

static input_result_t observeDown(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecord(&events, '[');
    tunnelPrevDownstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
    return kInputReady;
}

static input_result_t sendBodyAndClose(tunnel_t *t, line_t *l, input_t *input)
{
    discard observeDown(t, l, input);
    closeHere(t, l);
    return kInputReady;
}

static input_result_t closeOnHeader(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(consume(l, buf) == 'h', "receiver saw a body before its header");
    closeHere(t, l);
    return kInputReady;
}

static input_result_t transitionOnHeader(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(consume(l, buf) == 'h', "transparent receiver ran the protocol a second time");
    makeTransparent(t, l);
    return kInputReady;
}

static input_result_t sendInterleavedHeaders(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelNextUpstreamPayload(t, l, buf);
    // The other line must wait. Its reply can run between headers once we return.
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'o'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownstreamEst(t, l);
    return kInputReady;
}

static input_result_t interleavedReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (l == other_line)
        tunnelDownstreamPayload(path[kB], l, buf);
    else
        tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}

static input_result_t sendThreeHeaders(tunnel_t *t, line_t *l, input_t *input)
{
    discard sendHeader(t, l, input);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'j'));
    return kInputReady;
}

static void sendFromCompanion(tunnel_t *t, line_t *l)
{
    attach(t, l);
    // The association selects the same resolved entry for every byte.
    tunnel_t *entry = path[kB];
    tunnelDownstreamPayload(entry, outer_line, payload(outer_line, 'h'));
    tunnelDownstreamPayload(entry, outer_line, payload(outer_line, 'i'));
    tunnelDownstreamPayload(entry, outer_line, payload(outer_line, 'j'));
}

static input_result_t startOtherOnPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    tunnelNextUpstreamInit(t, other_line);
    return kInputReady;
}

static input_result_t transitionAfterForward(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelNextUpstreamPayload(t, l, buf);
    makeTransparent(t, l);
    return kInputReady;
}

static input_result_t sendManyHeaders(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelNextUpstreamPayload(t, l, buf);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    return kInputReady;
}

static input_result_t sendHeaderAtTurnLimit(tunnel_t *t, line_t *l, input_t *input)
{
    /* B receives x on the last event of this turn. Its forward returns
     * with both h and x queued before A can start the companion. */
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, l);
    discard sendHeader(t, l, input);
    return kInputReady;
}

static bool companion_started;

static input_result_t startOnHeader(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (consume(l, buf) == 'h' && ! companion_started)
    {
        companion_started = true;
        tunnelNextUpstreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, t->next), "the header was interrupted by a companion Init");
    }
    return kInputReady;
}

static void sendLaterPayload(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    tunnelPrevDownstreamPayload(t, outer_line, payload(outer_line, 'y'));
}

static void sendLaterThenClose(tunnel_t *t, line_t *l)
{
    sendLaterPayload(t, l);
    // L2 requests both transitions after sending y. Close wins in both orders.
    makeTransparent(t, outer_line);
    closeHere(t, outer_line);
    makeTransparent(t, outer_line);
    closeHere(t, outer_line);
    checkProtectedState(t, outer_line);
    twfRequire(! lineCanStartWork(outer_line, t), "a later request reopened a closing slot");
}

static void transitionWaitingSender(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    makeTransparent(t, outer_line);
    checkProtectedState(t, outer_line);
}

static input_result_t sendTwoHeaders(tunnel_t *t, line_t *l, input_t *input)
{
    discard sendHeader(t, l, input);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'j'));
    return kInputReady;
}

static input_result_t replyWithEst(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    tunnelPrevDownstreamEst(t, l);
    return kInputReady;
}

typedef enum
{
    kNestedPayload,
    kNestedEst,
    kNestedTransparency,
    kNestedClose
} nested_output_t;

/* B is forwarding x (or Est) to A behind an earlier header. A starts
 * a companion from that header. Its Init may submit y or request cleanup
 * on the first line. Neither may overtake the body or reenter the header. */
static void caseNestedOutput(twf_worker_env_t *env, nested_output_t output, bool across_yield)
{
    const bool signals = output == kNestedEst;
    companion_started  = false;
    twfSetCase(signals ? "Payload during a header must follow the waiting Est"
                       : "output during a header must follow the waiting body");
    events     = (twf_trace_t) {0};
    outer_line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], outer_line);
    other_line           = createLine(path[kA]);
    path[kA]->fnPayloadD = startOnHeader;
    path[kB]->fnInitU    = sendLaterPayload;
    path[kB]->fnPayloadU = across_yield ? sendManyHeaders : sendHeader;
    path[kB]->fnPayloadD = observeDown;
    path[kC]->fnPayloadU = signals ? replyWithEst : reflectDown;
    if (output == kNestedTransparency)
    {
        twfSetCase(across_yield ? "sender transparency preserves a queued body after a yield"
                                : "sender transparency preserves a queued body");
        path[kB]->fnInitU    = transitionWaitingSender;
        path[kB]->fnPayloadU = across_yield ? sendHeaderAtTurnLimit : sendHeader;
    }
    else if (output == kNestedClose)
    {
        twfSetCase("companion close wins over transparency and preserves the queued body");
        path[kB]->fnInitU    = sendLaterThenClose;
        path[kB]->fnPayloadU = across_yield ? sendManyHeaders : sendTwoHeaders;
    }
    tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
    unsigned offset = 0;
    if (across_yield)
    {
        const bool at_limit = output == kNestedTransparency;
        twfRequire(wloopDeferPending(&env->worker.dispatch.wake) &&
                       lineRunnableEventCount(outer_line) == (at_limit                 ? 2u
                                                              : output == kNestedClose ? 5u
                                                                                       : 4u) &&
                       ! lineRunnableEventCount(other_line) &&
                       lineCanStartWork(outer_line, path[kB]) == (output != kNestedClose),
                   "the final header and forward must both wait across the yield");
        twfRequire(twfLineRefCount(outer_line) == (output == kNestedClose ? 4u : 3u),
                   "waiting sends did not share one queue reference");
        offset = events.len;
        discard wloopProcessEvents(env->loop, 0);
    }
    if (output == kNestedTransparency)
    {
        checkTransparent(path[kB], outer_line);
        twfRequire(lineCanStartWork(outer_line, path[kA]) && lineCanStartWork(outer_line, path[kC]),
                   "B's transition disconnected A or C");
        tunnelPrevDownstreamPayload(path[kC], outer_line, payload(outer_line, 'y'));
    }
    const char *expected = signals ? (across_yield ? "hhey" : "hiey") : (across_yield ? "hhxy" : "[]hixy");
    if (output == kNestedTransparency && across_yield)
        expected = "hixy";
    if (output == kNestedClose)
        expected = across_yield ? "hhxyCDEA" : "[]hijxyCDEA";
    twfRequireEqualText(events.seq + offset, expected, "companion work passed a header, forward or Finish");
    twfRequire(lineRunnableEventCount(outer_line) == 0, "ordered delivery left a pending event");
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    if (output != kNestedClose)
        closeHere(path[kA], outer_line);
    checkDeath(outer_line);
    outer_line = other_line = NULL;
    path[kA]->fnPayloadD    = payloadDown;
    path[kB]->fnInitU       = initUp;
    path[kB]->fnPayloadU    = observeUp;
    path[kB]->fnPayloadD    = payloadDown;
    path[kC]->fnPayloadU    = tunnelDefaultUpstreamPayload;
}

static void caseHeaderBeforeBody(twf_worker_env_t *env)
{
    twfSetCase("a direct forward and Finish must not pass an earlier header to the same neighbor");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendHeader;
    path[kD]->fnPayloadU = reflectDown;
    path[kC]->fnPayloadD = sendBodyAndClose;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hdDEBA", "header, body and Finish arrived out of order");
    checkDeath(l);

    twfSetCase("a waiting forward preserves headers as a companion takes its turn");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendInterleavedHeaders;
    path[kD]->fnPayloadU = interleavedReply;
    other_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], other_line);
    l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hoiedDEBA", "an unrelated line ran inside the current traversal");
    checkDeath(l);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    other_line           = NULL;
    path[kD]->fnPayloadU = reflectDown;

    twfSetCase("queued headers keep their order through a transparent relay");
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadU = transitionAfterForward;
    path[kC]->fnPayloadU = sendThreeHeaders;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[]hijdDEA", "transition changed the order of pending submissions");
    checkDeath(l);

    twfSetCase("a companion can target the same selected relay throughout a transition");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = startOtherOnPayload;
    outer_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], outer_line);
    other_line        = createLine(path[kC]);
    path[kD]->fnInitU = sendFromCompanion;
    tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'q'));
    twfRequireEqualText(events.seq, "hij", "companion output was mistaken for the relay's header");
    closeHere(path[kA], outer_line);
    checkDeath(outer_line);
    closeHere(path[kC], other_line);
    checkDeath(other_line);
    outer_line = other_line = NULL;
    path[kD]->fnInitU       = initUp;
    path[kC]->fnPayloadU    = sendThreeHeaders;
    path[kB]->fnPayloadU    = observeUp;

    twfSetCase("a relay becomes transparent while the body waits at that receiver");
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadD = transitionOnHeader;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hijdDEA", "the transition lost the body's place in the queue");
    checkDeath(l);

    twfSetCase("an older header closes the receiver during a body send");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendHeader;
    path[kB]->fnPayloadD = closeOnHeader;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hADE", "the body reached a retired receiver or stranded a participant");
    checkDeath(l);

    path[kB]->fnPayloadD = payloadDown;

    twfSetCase("queued headers share the worker quantum and Finish follows the suffix");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendManyHeaders;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequire(lineIsAlive(l) && ! lineTunnelIsAttached(l, path[kC]) && wloopDeferPending(&env->worker.dispatch.wake) &&
                   lineRunnableEventCount(l) == 3 && l->backlog_count == 4,
               "line skipped the quantum or lost a terminal obligation");
    twfRequire(events.len == kTunnelDispatchQuantum + 3 && memcmp(events.seq, "[][]", 4) == 0,
               "wrong number of headers waited for the forwarding callback to return");
    for (unsigned i = 4; i < events.len; ++i)
        twfRequire(events.seq[i] == 'h', "a body or Finish passed the pending headers");
    const unsigned delivered = events.len;
    discard        wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq + delivered, "hdDEBA", "yield reordered the final header, body or Finish");
    checkDeath(l);

    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static input_result_t queueUpstreamHeader(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(t, l, buf);
    tunnelNextUpstreamPayload(t, l, payload(l, 'h'));
    return kInputReady;
}

static input_result_t closeWithoutBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard consume(l, buf);
    closeHere(t, l);
    return kInputReady;
}

static void caseFinishBehindHeader(void)
{
    twfSetCase("upstream Finish must deliver older output before reaching the connector");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadD = queueUpstreamHeader;
    path[kB]->fnPayloadD = reflectUp;
    path[kC]->fnPayloadU = closeWithoutBody;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelPrevDownstreamPayload(path[kE], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "dhDEBA", "upstream Finish passed the pending header");
    checkDeath(l);
    path[kC]->fnPayloadD = payloadDown;
    path[kB]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("an independent closer notifies its own neighbor before the earlier Finish arrives");
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadD = closeOnHeader;
    path[kC]->fnPayloadU = sendHeader;
    path[kC]->fnPayloadD = closeWithoutBody;
    path[kD]->fnPayloadU = reflectDown;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[]dhADE", "downstream Finish lost its inline turn after an independent loss");
    checkDeath(l);
    path[kB]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static unsigned filler_count;

static void countFiller(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++filler_count;
}

static unsigned       filler_events;
static const unsigned turn_limits[] = {
    0, kTunnelDispatchQuantum - 2, kTunnelDispatchQuantum - 1, kTunnelDispatchQuantum};

typedef enum
{
    kSingleRelay,
    kHandshake,
    kMixedTargets
} reply_path_t;

static reply_path_t reply_path;
static bool         finish_reply;

// For an upstream burst use one-byte markers at the destination. Est is
// downstream only. Both variants exercise the worker's event allowance.
static input_result_t receiveAfterBurst(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (sbufGetRawPtr(buf)[0] == '!')
    {
        lineReuseBuffer(l, buf);
        countFiller(t, l);
        return kInputReady;
    }
    respondWithBuffer(t, l, buf);
    return kInputReady;
}

static input_result_t forwardAfterBurst(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < filler_events; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}

static input_result_t queueHeaderDown(tunnel_t *t, line_t *l, input_t *input)
{
    discard forwardAfterBurst(t, l, input);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
    return kInputReady;
}

static input_result_t queueHeaderUp(tunnel_t *t, line_t *l, input_t *input)
{
    for (unsigned i = 0; i < filler_events; ++i)
        tunnelNextUpstreamPayload(t, l, payload(l, '!'));
    discard queueUpstreamHeader(t, l, input);
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
    return kInputReady;
}

static input_result_t sendReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                  *buf          = inputTake(input);
    const bool               upstream     = t == path[kA];
    TunnelPayloadSender      send_payload = upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload;
    send_payload(t, l, buf);
    if (reply_path != kSingleRelay)
    {
        // The first byte is a handshake. Only the negative control skips a hop for i.
        send_payload(t, l, payload(l, 'x'));
        if (reply_path != kMixedTargets)
            send_payload(t, l, payload(l, 'i'));
        else if (upstream)
            tunnelUpstreamPayload(path[kC], l, payload(l, 'i'));
        else
            tunnelDownstreamPayload(path[kB], l, payload(l, 'i'));
    }
    if (reply_path != kSingleRelay || ! finish_reply)
        send_payload(t, l, payload(l, 'y'));
    if (finish_reply)
        closeHere(t, l);
    return kInputReady;
}

static input_result_t transitionAfterReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(t, l, buf);
    makeTransparent(t, l);
    return kInputReady;
}

static input_result_t consumeHandshake(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'q', "relay received data before its handshake");
    lineReuseBuffer(l, buf);
    makeTransparent(t, l);
    return kInputReady;
}

static input_result_t replyThenFinish(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
    return kInputReady;
}

static input_result_t finishWithoutReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    closeHere(t, l);
    return kInputReady;
}

/* Downstream replies on A <- B <- C [<- D], mirrored upstream on A -> B -> C [-> D].
 * One relay submits h and becomes transparent after forwarding x. With two relays
 * the first consumes q and the second submits h. Neither may skip a hop.
 * A deliberately mixed path demonstrates why one producer must keep the same entry. */
static void caseTransparentOrder(twf_worker_env_t *env, bool upstream)
{
    const struct
    {
        reply_path_t route;
        const char  *open;
        const char  *up;
        const char  *down;
    } cases[] = {{kSingleRelay, "hxy", "hxC", "hxA"},
                 {kHandshake, "hxiy", "hxiyD", "hxiyA"},
                 {kMixedTargets, "hixy", "hixyD", "hixyA"}};
    for (unsigned i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        reply_path        = cases[i].route;
        const bool single = reply_path == kSingleRelay;
        tunnel_t  *end    = path[single ? kC : kD];
        end->fnInitU      = attach;

        if (upstream)
        {
            end->fnPayloadU       = receiveAfterBurst;
            end->prev->fnPayloadD = queueHeaderUp;
            path[kB]->fnPayloadU  = single ? transitionAfterForward : consumeHandshake;
            path[kA]->fnPayloadD  = sendReply;
        }
        else
        {
            path[kA]->fnEstD      = countFiller;
            path[kB]->fnPayloadU  = queueHeaderDown;
            end->prev->fnPayloadD = single ? transitionAfterReply : consumeHandshake;
            end->fnPayloadU       = sendReply;
        }
        for (unsigned j = 0; j < ARRAY_SIZE(turn_limits); ++j)
        {
            for (unsigned finish = 0; finish < 2; ++finish)
            {
                twfSetCase(upstream ? "upstream relay order at worker boundary"
                                    : "downstream relay order at worker boundary");
                finish_reply  = finish != 0;
                events        = (twf_trace_t) {0};
                filler_events = turn_limits[j];
                filler_count  = 0;
                line_t *l     = createLine(path[kA]);
                tunnelNextUpstreamInit(path[kA], l);
                sbuf_t *request = payload(l, single ? 'x' : 'q');
                if (upstream)
                    tunnelPrevDownstreamPayload(end, l, request);
                else
                    tunnelNextUpstreamPayload(path[kA], l, request);
                twfRequire(filler_count == filler_events, "lost a preliminary signal");
                if (filler_events != 0)
                {
                    twfRequire(wloopDeferPending(&env->worker.dispatch.wake), "expected a yield during the reply");
                    if (single && filler_events == kTunnelDispatchQuantum - 1)
                    {
                        checkTransparent(path[kB], l);
                        twfRequire(lineRunnableEventCount(l) == 3 && twfLineRefCount(l) == (finish_reply ? 4u : 3u),
                                   "header, body and remaining input must share one queue reference");
                    }
                    discard wloopProcessEvents(env->loop, 0);
                }
                const char *expected = finish_reply ? (upstream ? cases[i].up : cases[i].down) : cases[i].open;
                twfRequireEqualText(events.seq, expected, "relay changed the receiver's submission order");
                twfRequire(lineRunnableEventCount(l) == 0, "transition stranded a delivery");
                if (! finish_reply)
                {
                    checkTransparent(path[kB], l);
                    if (! single)
                        checkTransparent(path[kC], l);
                    closeHere(path[kA], l);
                }
                checkDeath(l);
            }
        }
        end->fnInitU = initUp;

        end->fnPayloadU       = tunnelDefaultUpstreamPayload;
        end->prev->fnPayloadD = payloadDown;
        path[kA]->fnPayloadD  = payloadDown;
        path[kA]->fnEstD      = estDown;
        path[kB]->fnPayloadU  = observeUp;
    }
}

static void caseQueuedHeader(twf_worker_env_t *env)
{
    twfSetCase("an independent relay sends a header and becomes transparent between worker turns");
    events               = (twf_trace_t) {0};
    path[kA]->fnEstD     = countFiller;
    path[kB]->fnPayloadU = forwardAfterBurst;
    path[kC]->fnInitU    = attach;
    path[kC]->fnPayloadU = replyThenFinish;
    filler_events        = kTunnelDispatchQuantum;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 2, "reply and Finish must wait for the next turn");
    tunnelPrevDownstreamPayload(path[kB], l, payload(l, 'h'));
    makeTransparent(path[kB], l);
    checkTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "hxA", "independent transition lost the header");
    checkDeath(l);

    twfSetCase("Finish cannot pass a queued header without a yield");
    events               = (twf_trace_t) {0};
    filler_events        = 0;
    reply_path           = kHandshake;
    path[kB]->fnPayloadU = queueHeaderDown;
    path[kC]->fnPayloadU = finishWithoutReply;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'q'));
    twfRequireEqualText(events.seq, "hA", "Finish skipped the header when the relay became transparent");
    checkDeath(l);

    twfSetCase("the last handshake byte and a pending Finish cross consecutive transitions");
    events               = (twf_trace_t) {0};
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = consumeHandshake;
    path[kD]->fnInitU    = attach;
    path[kD]->fnPayloadU = replyThenFinish;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'q'));
    twfRequireEqualText(events.seq, "hA", "a second transition lost the pending header");
    checkDeath(l);
    path[kA]->fnEstD     = estDown;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kD]->fnInitU    = initUp;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void holdInitAtB(tunnel_t *t, line_t *l)
{
    attach(t, l);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamEst(t, l);
}

/* B is waiting to start C. Leave one downstream Est pending across a
 * real worker yield so even a new upstream traversal must join the FIFO. */
static line_t *createBackloggedLine(twf_worker_env_t *env)
{
    filler_count      = 0;
    path[kA]->fnEstD  = countFiller;
    path[kB]->fnInitU = holdInitAtB;
    line_t *l         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequire(filler_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 &&
                   wloopDeferPending(&env->worker.dispatch.wake),
               "Est did not span a worker turn");
    path[kA]->fnEstD  = estDown;
    path[kB]->fnInitU = initUp;
    return l;
}

static input_result_t queueStartAndData(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(l, buf);
    twfRecord(&events, '[');
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'y'));
    twfRecord(&events, ']');
    return kInputReady;
}

static void transitionOnInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    tunnelNextUpstreamInit(t, l);
    makeTransparent(t, l);
}

static void caseTransparentWhileForwarding(twf_worker_env_t *env, bool during_init)
{
    twfSetCase(during_init ? "queued bytes cannot overtake the Init that makes a relay transparent"
                           : "queued bytes cannot overtake the payload that makes a relay transparent");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    other_line           = createBackloggedLine(env);
    path[kB]->fnPayloadU = queueStartAndData;
    path[kC]->fnInitU    = during_init ? transitionOnInit : initUp;
    path[kC]->fnPayloadU = transitionAfterForward;
    path[kE]->fnInitU    = recordOtherInit;
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'q'));
    twfRequire(! lineTunnelIsAttached(other_line, path[kC]) && other_line->backlog_count == 4 &&
                   lineRunnableEventCount(other_line) == 2,
               "a same-direction send on another line jumped the backlog");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[]eixy", "pending output jumped ahead of the transition");
    checkTransparent(path[kC], other_line);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    other_line = NULL;
    closeHere(path[kA], l);
    checkDeath(l);
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kE]->fnInitU    = initUp;
}

static input_result_t reverseThenForward(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamEst(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'r'));
    return kInputReady;
}

static void reverseThenInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    tunnelPrevDownstreamEst(t, l);
    tunnelNextUpstreamInit(t, l);
    twfRequire(lineTunnelIsAttached(l, path[kE]), "the first reversal deferred later upstream Init");
    closeHere(t, l);
}

static void caseReverseThenForward(void)
{
    twfSetCase("defer only the opposite direction in a mixed callback");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = reverseThenForward;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'u'));
    twfRequireEqualText(events.seq, "[u]er", "a reverse Est delayed synchronous upstream output");
    closeHere(path[kA], l);
    checkDeath(l);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("upstream Init after a reverse Est must run before local close");
    events            = (twf_trace_t) {0};
    path[kB]->fnInitU = reverseThenInit;
    l                 = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "CDEeA", "late Init, missed Est or missing Finish");
    checkDeath(l);
    path[kB]->fnInitU = initUp;
}

static void observeInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    twfRecord(&events, '[');
    tunnelNextUpstreamInit(t, l);
    twfRequire(lineCanStartWork(l, t) && ! lineCanStartWork(l, t->next), "Init refusal retired its waiting caller");
    checkProtectedState(t, l);
    checkRetired(t->next, l);
    // Deliberately retry on this same line while the first rejection's Finish is queued.
    tunnelNextUpstreamInit(t, l);
    const unsigned recycled = twfRecycleCount();
    tunnelNextUpstreamPayload(t, l, payload(l, '!'));
    checkRetired(t->next, l);
    twfRequire(twfRecycleCount() == recycled + 1 && lineRunnableEventCount(l) == 1,
               "retrying Init admitted data or started a second close");
    twfRecord(&events, ']');
}

static void caseMiddleCreator(void)
{
    twfSetCase("close outside a callback finishes upstream before returning to an internal creator");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kB]);
    tunnelNextUpstreamInit(path[kB], l);
    closeHere(path[kC], l);
    twfRequireEqualText(events.seq, "DEB", "Finish ran out of order or crossed the creator");
    checkDeath(l);
}

static void startWriteAndRetire(tunnel_t *t, line_t *l)
{
    discard l;
    twfRecord(&events, '[');
    for (unsigned i = 0; i < filler_events; ++i)
        tunnelPrevDownstreamEst(t, other_line);
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    retireB(t, other_line);
    twfRequire(other_line->backlog_count == filler_events + 3 &&
                   lineRunnableEventCount(other_line) == filler_events + 2 &&
                   ! lineTunnelIsAttached(other_line, t->next),
               "queued cleanup ran before its Init or created multiple FIFO positions");
    const unsigned before = twfRecycleCount();
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, '!'));
    twfRequire(twfRecycleCount() == before + 1 && other_line->backlog_count == filler_events + 3 &&
                   lineRunnableEventCount(other_line) == filler_events + 2,
               "a pending cleanup admitted a new producer write");
    twfRecord(&events, ']');
}

static input_result_t recordChildPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    checkProtectedState(t->prev, l);
    twfRequire(! lineCanStartWork(l, t->prev), "the queued close reopened before the last delivery");
    discard consume(l, buf);
    return kInputReady;
}

static void requestLateCleanup(tunnel_t *t, line_t *l)
{
    if (l == other_line)
        return;
    tunnelCloseFrom(t, other_line);
    twfRequire(! lineCanStartWork(other_line, t), "a queued close permitted another task");
}

static void queueHandoff(tunnel_t *t, line_t *l)
{
    discard l;
    markCleanup(t, other_line);
    tunnelMakeTransparent(t, other_line);
}

static input_result_t submitBeforeHandoff(tunnel_t *t, line_t *l, input_t *incoming)
{
    // B or D has older input than C's handoff, but forwarding to C
    // happens later. Its own protocol must never see that forward.
    if (l == other_line)
    {
        if (t == path[kB])
            discard observeUp(t, l, incoming);
        else
            discard observeDown(t, l, incoming);
        twfRequire(lineRunnableEventCount(l) == 2 && tunnelDispatchHasRunnableEntries(l),
                   "C's ready transition and the later Payload must both count during delivery");
        return kInputReady;
    }
    sbuf_t *buf = inputTake(incoming);
    if (t == path[kB])
    {
        tunnelUpstreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelNextUpstreamPayload(t, l, buf);
    }
    else
    {
        tunnelDownstreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelPrevDownstreamPayload(t, l, buf);
    }
    return kInputReady;
}

static input_result_t receiveHandoff(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(l != other_line && sbufGetRawPtr(buf)[0] == '!', "old protocol received a late forward");
    lineReuseBuffer(l, buf);
    queueHandoff(t, l);
    return kInputReady;
}

static void caseQueuedHandoff(void)
{
    twfSetCase("a new forward cannot pass its receiver's queued cleanup");
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    path[kB]->fnPayloadU = submitBeforeHandoff;
    path[kD]->fnPayloadD = submitBeforeHandoff;
    path[kC]->fnPayloadU = path[kC]->fnPayloadD = receiveHandoff;
    for (unsigned up = 0; up < 2; ++up)
    {
        events     = (twf_trace_t) {0};
        other_line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], other_line);
        if (up)
            tunnelNextUpstreamPayload(path[kA], l, payload(l, '!'));
        else
            tunnelPrevDownstreamPayload(path[kE], l, payload(l, '!'));
        twfRequireEqualText(events.seq, "[]kx", "C ran its old protocol after handing off the slot");
        checkTransparent(path[kC], other_line);
        closeHere(path[kA], other_line);
        checkDeath(other_line);
    }
    closeHere(path[kA], l);
    checkDeath(l);
    other_line           = NULL;
    path[kB]->fnPayloadU = observeUp;
    path[kD]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static void reblockUpload(tunnel_t *t, line_t *line)
{
    tunnelReleaseUpstreamInput(t, line);
    twfRequire(lineRunnableEventCount(line) == 6, "reopening the gate missed one of the two uploads");
    tunnelHoldUpstreamInput(t, line);
}

static input_result_t releaseUploadOnReply(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    char tag = consume(line, buf);
    if (tag == 'r')
    {
        reblockUpload(t, line);
        return kInputReady;
    }
    twfRequire(tag == 'h', "a reply entered the protocol after handoff");
    tunnelReleaseUpstreamInput(t, line);
    return kInputReady;
}

static void caseReceiverPromotion(twf_worker_env_t *env)
{
    twfSetCase("a reply restores older input and a waiting handoff ahead of another receiver");
    events               = (twf_trace_t) {0};
    path[kC]->fnEstD     = queueHandoff;
    path[kC]->fnPayloadD = releaseUploadOnReply;
    line_t *companion    = createLine(path[kA]);
    other_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], companion);
    tunnelNextUpstreamInit(path[kA], other_line);

    // C blocks x again during reply r. The first Est can still pass.
    // Reply h releases x for good, so x and cleanup precede the second Est.
    wloopEnterOperation();
    tunnelHoldUpstreamInput(path[kC], other_line);
    tunnelNextUpstreamPayload(path[kB], other_line, payload(other_line, 'x'));
    tunnelPrevDownstreamEst(path[kD], companion);
    tunnelPrevDownstreamPayload(path[kD], other_line, payload(other_line, 'r'));
    tunnelPrevDownstreamEst(path[kB], other_line);
    tunnelPrevDownstreamPayload(path[kD], other_line, payload(other_line, 'h'));
    tunnelPrevDownstreamEst(path[kB], other_line);
    tunnelNextUpstreamPayload(path[kB], other_line, payload(other_line, 'y'));
    tunnelPrevDownstreamPayload(path[kD], other_line, payload(other_line, 'z'));
    twfRequire(! events.len && lineRunnableEventCount(other_line) == 5 && twfWorkerRunnableCount(env) == 1,
               "three replies and two Est events should give their line one worker turn");
    wloopLeaveOperation(env->loop);

    twfRequireEqualText(events.seq, "rehxkeyz", "the reopened input or handoff lost its original position");
    checkTransparent(path[kC], other_line);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    closeHere(path[kA], companion);
    checkDeath(companion);
    other_line           = NULL;
    path[kC]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kC]->fnPayloadD = payloadDown;
}

static void caseOrderedClose(twf_worker_env_t *env)
{
    twfSetCase("companion Init and output precede a coalesced close or transition");
    path[kB]->fnEstD = startWriteAndRetire;
    path[kA]->fnEstD = countFiller;
    for (unsigned close = 0; close < 2; ++close)
    {
        request_close = close != 0;
        for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
        {
            events        = (twf_trace_t) {0};
            filler_events = turn_limits[i];
            filler_count  = 0;
            line_t *l     = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], l);
            other_line        = createLine(path[kA]);
            path[kB]->fnInitU = attach;
            tunnelNextUpstreamInit(path[kA], other_line);
            path[kB]->fnInitU    = initUp;
            path[kC]->fnInitU    = recordOtherInit;
            path[kC]->fnPayloadU = recordChildPayload;
            tunnelPrevDownstreamEst(path[kC], l);
            twfRequire(filler_count == filler_events, "lost a signal before companion startup");
            if (filler_events)
            {
                const unsigned pending = filler_events + 3 - kTunnelDispatchQuantum;
                twfRequire(other_line->backlog_count == pending &&
                               twfLineRefCount(other_line) == (request_close ? 4u : 3u) &&
                               wloopDeferPending(&env->worker.dispatch.wake),
                           "yield lost a queued obligation or reference");
                if (request_close)
                    tunnelCloseFrom(path[kB], other_line);
                else
                    tunnelMakeTransparent(path[kB], other_line);
                checkProtectedState(path[kB], other_line);
                twfRequire(! lineCanStartWork(other_line, path[kB]) && other_line->backlog_count == pending,
                           "a duplicate jumped the pending control across a yield");
                discard wloopProcessEvents(env->loop, 0);
            }
            twfRequireEqualText(events.seq, request_close ? "[]ixkCA" : "[]ixk", "cleanup passed admitted work");
            if (! request_close)
            {
                checkTransparent(path[kB], other_line);
                closeHere(path[kA], other_line);
            }
            checkDeath(other_line);
            path[kC]->fnInitU    = initUp;
            path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
            closeHere(path[kA], l);
            checkDeath(l);
        }
    }

    path[kA]->fnEstD = estDown;
    twfSetCase("earlier received Finish owns cleanup before a queued local request");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    other_line = createBackloggedLine(env);
    tunnelDownstreamEst(path[kB], other_line);
    closeHere(path[kA], other_line);
    path[kB]->fnEstD = requestLateCleanup;
    tunnelPrevDownstreamEst(path[kC], l);
    twfRequire(other_line->backlog_count == 3 && lineRunnableEventCount(other_line) == 2,
               "missing Est or Finish, or the pending close became eligible before them");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "B", "a pending close interfered with an earlier Finish");
    checkDeath(other_line);
    closeHere(path[kA], l);
    checkDeath(l);
    other_line       = NULL;
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
}

static void initAfterSourceClose(tunnel_t *t, line_t *l)
{
    twfRequire(t == path[kC] && lineCanStartWork(l, path[kB]) && ! events.len && ! l->pending_init,
               "the successor lost its preparation or could not start the next hop");
    twfRecord(&events, 'i');
    initUp(t, l);
}

static void caseParkedPredecessor(twf_worker_env_t *env)
{
    twfSetCase("a parked source Finish allows a delayed Init without releasing prepared input early");
    path[kC]->fnInitU = initAfterSourceClose;
    for (unsigned cancel = 0; cancel < 2; ++cancel)
    {
        events    = (twf_trace_t) {0};
        line_t *l = createBackloggedLine(env);
        markCleanup(path[kB], l);
        tunnelHoldUpstreamInput(path[kB], l);
        tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelDownstreamEst(path[kB], l);
        closeHere(path[kA], l);
        tunnelNextUpstreamInit(path[kB], l);
        tunnelReleaseUpstreamInput(path[kB], l);
        discard wloopProcessEvents(env->loop, 0);
        twfRequire(! events.len && lineCanStartWork(l, path[kB]) && l->pending_init == path[kC] &&
                       l->backlog_count == 3 && lineRunnableEventCount(l) == 1 &&
                       wloopDeferPending(&env->worker.dispatch.wake),
                   "Unblock released x or Finish before the pending Init handoff");
        checkFresh(path[kC], l);
        if (cancel)
            tunnelFailLine(path[kB], l);
        discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(events.seq,
                            cancel ? "k" : "i[x]BCDEk",
                            "late Init reordered input, missed cleanup or forwarded after Abort");
        if (cancel)
            checkFresh(path[kC], l);
        checkDeath(l);
    }
    path[kC]->fnInitU = initUp;
}

static void retrySelectedWrite(tunnel_t *t, line_t *l)
{
    twfRequire(t == path[kA] && tunnelWriteUpstream(t, l) == kTunnelFlowProceed,
               "writer woke before the selected handoff cleared");
    twfRecord(&events, 'w');
}

static void caseDeferredPredecessor(twf_worker_env_t *env)
{
    twfSetCase("a live sender may extend its path before receiving Finish");
    events    = (twf_trace_t) {0};
    line_t *l = createBackloggedLine(env);
    tunnelNextUpstreamInit(path[kB], l);
    closeHere(path[kA], l);
    checkRetired(path[kA], l);
    checkFresh(path[kC], l);
    twfRequire(lineCanStartWork(l, path[kB]), "queued Init lost its live sender");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "BCDE", "Finish failed to reach the new participants");
    checkDeath(l);

    twfSetCase("a transparent selector exposes the pending handoff behind an alternate Init");
    events                    = (twf_trace_t) {0};
    l                         = createBackloggedLine(env);
    path[kA]->onRetryUpstream = retrySelectedWrite;
    tunnelSelectUpstreamInit(path[kB], l, path[kD]);
    tunnelNextUpstreamPayload(path[kB], l, payload(l, 'x'));
    twfRequire(! tunnelNeighborPayloadBlocked(path[kA], l, true), "writer looked past an active protocol");
    makeTransparent(path[kB], l);
    checkTransparent(path[kB], l);
    checkFresh(path[kD], l);
    twfRequire(! tunnelConsumerPaused(path[kA], l, true) && tunnelNeighborPayloadBlocked(path[kA], l, true) &&
                   tunnelWriteUpstream(path[kA], l) == kTunnelFlowWaiting,
               "a queued upload behind the selected Init did not stop the writer");
    discard wloopProcessEvents(env->loop, 0);
    checkFresh(path[kC], l);
    twfRequire(lineCanStartWork(l, path[kE]), "transition incorrectly canceled a valid Init");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "exwDE", "alternate Init, upload, writer retry or Finish ran out of order");
    checkDeath(l);
    path[kA]->onRetryUpstream = NULL;

    // Forwarding B(x) must not pull a pending C(Init) past an earlier
    // B(Finish). Reversing those two entries must deliver x before close.
    const struct
    {
        bool        with_payload;
        bool        init_first;
        const char *expected;
    } orders[] = {{false, true, "CDE"}, {false, false, ""}, {true, true, "xCDE"}, {true, false, ""}};
    for (unsigned i = 0; i < ARRAY_SIZE(orders); ++i)
    {
        twfSetCase(orders[i].with_payload ? "a forward cannot pull Init across its predecessor's Finish"
                                          : "the last transparent slot lives until its Finish");
        events = (twf_trace_t) {0};
        l      = createBackloggedLine(env);
        tunnelDownstreamEst(path[kB], l); // B's earlier Est stays ahead of Finish.
        if (orders[i].with_payload)
            tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        if (orders[i].init_first)
            tunnelNextUpstreamInit(path[kB], l);
        closeHere(path[kA], l);
        if (! orders[i].init_first)
            tunnelNextUpstreamInit(path[kB], l);
        makeTransparent(path[kB], l);
        checkTransparent(path[kB], l);
        checkFresh(path[kC], l);
        const unsigned queued = orders[i].with_payload ? 4 : 3;
        twfRequire(lineIsAlive(l) && l->backlog_count == queued && twfLineRefCount(l) == 4,
                   "last transparent relay lost the creator or shared queue reference");
        discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(events.seq, orders[i].expected, "Init crossed its predecessor's Finish");
        checkRetired(path[kB], l);
        if (orders[i].init_first)
            checkRetired(path[kC], l);
        else
            checkFresh(path[kC], l);
        checkDeath(l);
    }

    twfSetCase("an uninitialized neighbor owes no Finish at the worker boundary");
    events = (twf_trace_t) {0};
    l      = createBackloggedLine(env);
    for (unsigned i = 0; i < kTunnelDispatchQuantum - 1; ++i)
        tunnelDownstreamEst(path[kB], l);
    closeHere(path[kA], l);
    tunnelNextUpstreamInit(path[kB], l);
    makeTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    // Finish used the last turn. WW canceled the stale Init without
    // entering the fresh slot or spending another event allowance.
    twfRequire(! lineIsAlive(l) && ! lineRunnableEventCount(l) && twfLineRefCount(l) == 1 && ! l->pending_init,
               "retirement retained an unreachable Init or its receiver");
    checkRetired(path[kB], l);
    checkFresh(path[kC], l);
    discard wloopProcessEvents(env->loop, 0);
    checkFresh(path[kC], l);
    twfRequireEqualText(events.seq, "", "late Init or Finish entered an uninitialized slot");
    checkDeath(l);
}

static bool transparent_predecessor;

static input_result_t startAfterReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(t, l, buf);
    tunnelNextUpstreamInit(t, l);
    if (transparent_predecessor)
        makeTransparent(t, l);
    return kInputReady;
}

static input_result_t forwardThenClose(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (sbufGetRawPtr(buf)[0] == '!')
    {
        lineReuseBuffer(l, buf);
        countFiller(t, l);
        return kInputReady;
    }
    twfRequire(! lineTunnelIsAttached(l, path[kD]) && lineRunnableEventCount(l) == 1,
               "D's Init did not wait for the worker FIFO");
    tunnelNextUpstreamPayload(t, l, buf);
    closeHere(t, l);
    return kInputReady;
}

static void recordDeferredInit(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t->prev), "D lost its predecessor before Init");
    attach(t, l);
    twfRecord(&events, 'i');
}

static input_result_t respondAfterBurst(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < filler_events; ++i)
        tunnelNextUpstreamPayload(t, l, payload(l, '!'));
    tunnelNextUpstreamPayload(t, l, buf);
    return kInputReady;
}

/* C replays input toward A while waiting to initialize D. A submits B(x),
 * then C submits D(Init). B forwards x through C and closes. The FIFO
 * must begin with D(Init), D(x), C(Finish), even at a worker yield. */
static void caseFinishBehindInit(twf_worker_env_t *env)
{
    path[kA]->fnPayloadD = respondAfterBurst;
    path[kB]->fnPayloadU = forwardThenClose;
    path[kC]->fnInitU    = attach;
    path[kC]->fnPayloadD = startAfterReply;
    path[kD]->fnInitU    = recordDeferredInit;
    path[kD]->fnPayloadU = respond;
    for (unsigned transparent = 0; transparent < 2; ++transparent)
    {
        transparent_predecessor = transparent != 0;
        for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
        {
            twfSetCase("upstream Finish must honor a queued Init across a yield");
            events    = (twf_trace_t) {0};
            line_t *l = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], l);
            filler_events = turn_limits[i];
            filler_count  = 0;
            tunnelDownstreamPayload(path[kC], l, payload(l, 'x'));
            twfRequire(filler_count == filler_events, "lost a signal before the pending Init");
            if (filler_events == kTunnelDispatchQuantum - 1)
                twfRequire(lineTunnelIsAttached(l, path[kC]) && ! lineTunnelIsAttached(l, path[kD]) &&
                               l->backlog_count == 4 && lineRunnableEventCount(l) == 2 &&
                               wloopDeferPending(&env->worker.dispatch.wake),
                           "last event of the turn retired C before D could initialize");
            if (wloopDeferPending(&env->worker.dispatch.wake))
                discard wloopProcessEvents(env->loop, 0);
            twfRequireEqualText(events.seq, transparent ? "ixDA" : "ixCDA", "Finish overtook D's Init or payload");
            checkDeath(l);
        }
    }
    path[kA]->fnPayloadD = payloadDown;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadD = payloadDown;
    path[kD]->fnInitU    = initUp;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t replyAndClose(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < filler_events; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
    return kInputReady;
}

static input_result_t replayBehindFinish(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecord(&events, '[');
    tunnelDownstreamEst(t, l);
    checkProtectedState(t, l);
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 1, "late Est entered or queued on a sealed edge");
    tunnelPrevDownstreamPayload(t, l, buf);
    twfRecord(&events, ']');
    return kInputReady;
}

static void caseQueuedFinish(twf_worker_env_t *env)
{
    twfSetCase("self-directed Est cannot pull a queued downstream Finish into Payload");
    path[kB]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadU = replyAndClose;
    path[kB]->fnEstD     = countFiller;
    path[kB]->fnPayloadD = replayBehindFinish;
    for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
    {
        events        = (twf_trace_t) {0};
        filler_events = turn_limits[i];
        filler_count  = 0;
        line_t *l     = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], l);
        tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        if (wloopDeferPending(&env->worker.dispatch.wake))
            discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(events.seq, "DE[x]BA", "close lost Est or interrupted the payload");
        twfRequire(filler_count == filler_events, "a late Est reached a finished slot or canceled an earlier Est");
        checkDeath(l);
    }
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kB]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kB]->fnPayloadD = payloadDown;
}

static void rejectInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    twfRecord(&events, 'c');
    closeHere(t, l);
}

static void caseCloseInit(void)
{
    twfSetCase("a rejected Init cannot reopen C or attach D and E");
    events            = (twf_trace_t) {0};
    path[kB]->fnInitU = observeInit;
    path[kC]->fnInitU = rejectInit;
    line_t *l         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "[c]BA", "Init ran twice or Finish reached an uninitialized side");
    checkRetired(path[kC], l);
    checkFresh(path[kD], l);
    checkFresh(path[kE], l);
    checkDeath(l);
    path[kB]->fnInitU = initUp;
    path[kC]->fnInitU = initUp;
}

static input_result_t sendThenClose(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
    twfRequire(lineCanStartWork(l, t->prev) && ! lineCanStartWork(l, t), "close changed the wrong slot");
    twfRequire(! lineTunnelIsAttached(l, t) && lineTunnelIsAttached(l, t->prev), "close did not retire the sender");
    // Deliberately probe stale work while the earlier payload and Finish are still queued.
    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamFinish(t, l);
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 2, "stale sender added another Finish");
    const uint32_t recycled = twfRecycleCount();
    tunnelPrevDownstreamPayload(t, l, payload(l, '!'));
    twfRequireEqualU32(twfRecycleCount(), recycled + 1, "closed line retained a new payload");
    return kInputReady;
}

static input_result_t retireLastOnReply(tunnel_t *owner, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard consume(l, buf);
    checkRetired(owner->next, l);
    closeHere(owner, l);
    // The test observer can still inspect metadata after local cleanup. The
    // frame keeps this otherwise empty line alive until the handler returns.
    checkRetired(owner, l);
    twfRequire(l->lifetime_holds == 1 && ! lineHasParticipants(l) && lineIsAlive(l) && ! lineRunnableEventCount(l) &&
                   twfLineRefCount(l) == 3,
               "last retirement released the initial reference inside a flow callback");
    return kInputReady;
}

static void caseClosePayload(void)
{
    twfSetCase("a retired sender cannot add work behind its final payload and Finish");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendThenClose;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'z'));
    // Upstream Finish is synchronous. The reply and downstream Finish wait for unwind.
    twfRequireEqualText(events.seq, "[DE]zBA", "requested close lost earlier work or admitted later work");
    checkDeath(l);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("the creator retires inside its final reply before a stale Finish");
    events               = (twf_trace_t) {0};
    path[kA]->fnPayloadD = retireLastOnReply;
    path[kB]->fnInitU    = attach;
    path[kB]->fnPayloadU = sendThenClose;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamInit(path[kA], l); // Duplicate Init must leave B's active slot untouched.
    checkProtectedState(path[kB], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'z'));
    twfRequireEqualText(events.seq, "z", "stale Finish ran after the creator retired");
    checkDeath(l);
    path[kA]->fnPayloadD = payloadDown;
    path[kB]->fnInitU    = initUp;
    path[kB]->fnPayloadU = observeUp;
}

static input_result_t closeAfterBatch(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
    return kInputReady;
}

typedef struct
{
    wloop_deferred_t wake;
    tunnel_t        *owner;
    line_t          *line;
} independent_loss_t;

static void retireOnWorker(void *arg)
{
    independent_loss_t *loss = arg;
    twfRequire(loss->line->lifetime_holds == 0 && lineCanStartWork(loss->line, loss->owner),
               "owning participant did not survive until its independent event");
    closeHere(loss->owner, loss->line);
    lineUnref(loss->line);
}

static void caseIndependentLoss(twf_worker_env_t *env, bool endpoint)
{
    twfSetCase(endpoint ? "endpoint closes on its worker before queued data and Finish"
                        : "two adjacent closers each finish only their own side");
    events            = (twf_trace_t) {0};
    filler_count      = 0;
    tunnel_t *first   = path[endpoint ? kB : kC];
    first->fnPayloadU = closeAfterBatch;
    path[kA]->fnEstD  = countFiller;
    line_t *l         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    /* Queue an independent owner event first. It runs after the active
     * stack unwinds but before dispatch resumes its older deferred work. */
    independent_loss_t loss = {.line = l, .owner = first->prev};
    lineRef(l);
    twfRequire(wloopDefer(env->loop, &loss.wake, retireOnWorker, &loss), "could not queue independent loss");
    tunnelNextUpstreamPayload(path[kA], l, payload(l, '!'));
    twfRequire(filler_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 && l->backlog_count == 2 &&
                   ! lineCanStartWork(l, first) && lineCanStartWork(l, loss.owner),
               "incorrect participants before yield");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(
        events.seq, endpoint ? "CDE" : "[DE]A", "payload crossed a retired slot or Finish was repeated");
    checkDeath(l);
    path[kA]->fnEstD     = estDown;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static input_result_t yieldAfterBatch(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (*(const char *) sbufGetRawPtr(buf) == 'n')
    {
        discard consume(l, buf);
        return kInputReady;
    }
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        if (l->is_packet_line)
            tunnelPacketPrevDownstreamPause(t, l);
        else
            tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}

static void caseYield(twf_worker_env_t *env)
{
    twfSetCase("a fresh read cannot pass a queued write across a worker yield");
    filler_count         = 0;
    events               = (twf_trace_t) {0};
    path[kA]->fnEstD     = countFiller;
    path[kE]->fnPayloadU = yieldAfterBatch;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'o'));
    twfRequire(filler_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 &&
                   wloopDeferPending(&env->worker.dispatch.wake),
               "yield did not retain the suffix");
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'n'));
    twfRequireEqualText(events.seq, "[]", "a later read ran before pending data");
    twfRequire(twfLineRefCount(l) == 3 && lineRunnableEventCount(l) == 2,
               "queued messages did not share one reference");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[]o[n]", "read delivery crossed the earlier write");
    twfRequire(! wloopDeferPending(&env->worker.dispatch.wake) && lineRunnableEventCount(l) == 0,
               "drain left a wakeup or pending delivery");
    closeHere(path[kA], l);
    checkDeath(l);
}

/* B borrows L1 and owns L2. Each line keeps its own destination through
 * the delayed handoff to the transparent C and the final recipient D. */
static input_result_t sendCompanionDatagram(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(lineGetDestinationAddressContext(l)->port == 9000, "companion changed the client destination");
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, buf);
    return kInputReady;
}

static input_result_t receiveCompanionDatagram(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t            *buf   = inputTake(input);
    routing_context_t *route = lineGetRoutingContext(l);
    twfRequire(l == other_line && t == path[kD] && route->local_listener_port == 101 &&
                   route->peer_source_port == 202 && route->dest_ctx.port == 53 && route->src_ctx.domain != NULL &&
                   strcmp(route->src_ctx.domain, "first") == 0 && ! route->src_ctx.domain_constant &&
                   addresscontextIsIp(&route->dest_ctx) && route->dest_ctx.domain != NULL &&
                   strcmp(route->dest_ctx.domain, "seen") == 0,
               "queued datagram lost its route, observation or borrowed name");
    discard consume(l, buf);
    return kInputReady;
}

static void caseDatagramRoute(twf_worker_env_t *env)
{
    twfSetCase("companion line owns its endpoint through yield and retirement");
    path[kB]->fnEstD           = countFiller;
    path[kB]->fnPayloadU       = sendCompanionDatagram;
    path[kD]->fnPayloadU       = receiveCompanionDatagram;
    line_t            *root    = createLine(path[kA]);
    routing_context_t *ingress = lineGetRoutingContext(root);
    twfRequire(addresscontextSetIpAddressPortProtocol(&ingress->dest_ctx, "127.0.0.1", 9000, IP_PROTO_UDP),
               "invalid UDP client endpoint");
    addresscontextDomainSetConstMem(&ingress->src_ctx, "first", 5);
    ingress->local_listener_port = 101;
    ingress->peer_source_port    = 202;
    tunnelNextUpstreamInit(path[kA], root);
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        const bool cancel = mode == 2;
        events            = (twf_trace_t) {0};
        other_line        = createLine(path[kB]);
        lineCopyIngressContext(other_line, root);
        routing_context_t *route = lineGetRoutingContext(other_line);
        twfRequire(addresscontextSetIpAddressPortProtocol(&route->dest_ctx, "127.0.0.2", 53, IP_PROTO_UDP),
                   "invalid datagram endpoint");
        twfRequire(addresscontextSetObservedDomain(&route->dest_ctx, (const uint8_t *) "seen", 4),
                   "missing observation");
        if (mode == 1)
            addresscontextSetTransportOffer(&route->dest_ctx, kAddressContextTransportBoth);
        tunnelNextUpstreamInit(path[kB], other_line);
        makeTransparent(path[kC], other_line);
        tunnelNextUpstreamPayload(path[kA], root, payload(root, 'u'));
        twfRequire(lineRunnableEventCount(other_line) == 1 && twfLineRefCount(other_line) == 3,
                   "datagram lost its line reference across the yield");
        if (cancel)
            closeHere(path[kD], other_line);
        discard wloopProcessEvents(env->loop, 0);
        if (! cancel)
        {
            twfRequireEqualText(events.seq, "u", "lost companion datagram");
            twfRequire(route->dest_ctx.port == 53 && ingress->dest_ctx.port == 9000 &&
                           ! lineQueuedCost(other_line, true).charge,
                       "companion delivery changed endpoints or retained a charge");
            closeHere(path[kB], other_line);
        }
        checkDeath(other_line);
    }
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
    path[kB]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kB]->fnPayloadU = observeUp;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

/* Keep more than UINT16_MAX records outstanding even after the first
 * turn. Only packet lines can use that many controls. On normal lines
 * submit dedicated empty buffers with a large Payload binding. They do
 * not fit any pool tier. The pool destroys them on recycle. Count every
 * recycle through the fixture wrapper, including cancellations, without
 * storing all the pointers in its 8192-entry live-buffer ledger. */
enum
{
    kBurstCount = UINT16_MAX + 1U + kTunnelDispatchQuantum
};

static unsigned burst_received;

static input_result_t receiveBurst(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    if (l == other_line)
    {
        consume(l, buf);
        return kInputReady;
    }
    twfRequire(! sbufGetLength(buf), "unexpected burst content");
    ++burst_received;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void bindBurst(tunnel_t *owner, line_t *line, bool up, buffer_budget_t *budget)
{
    const size_t cost = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment;
    bufferbudgetInit(budget, (buffer_budget_cost_t) {0, kBurstCount * cost});
    twfRequire(lineTryRebindBudget(owner, line, up, budget, SIZE_MAX), "burst budget unavailable");
    burst_received = 0;
}

static void queueBurst(tunnel_t *t, line_t *l)
{
    for (unsigned i = 0; i < kBurstCount; ++i)
        tunnelNextUpstreamPayload(t, l, sbufCreate(0));
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    closeHere(t, other_line);
    twfRequire(lineRunnableEventCount(l) == kBurstCount && other_line->backlog_count == 3 &&
                   ! lineTunnelIsAttached(other_line, path[kB]) && ! lineCanStartWork(other_line, t),
               "burst lost an event, entered the companion or reopened a closing slot");
}

static void caseLargeBacklog(twf_worker_env_t *env)
{
    twfSetCase("large backlogs retain one ready entry while a new line runs to completion");
    events               = (twf_trace_t) {0};
    path[kA]->fnEstD     = queueBurst;
    path[kB]->fnInitU    = attach;
    path[kB]->fnPayloadU = receiveBurst;
    line_t         *root = createLine(path[kA]);
    buffer_budget_t burst;
    bindBurst(path[kA], root, true, &burst);
    tunnelNextUpstreamInit(path[kA], root);
    other_line              = createLine(path[kA]);
    path[kB]->fnInitU       = recordOtherInit;
    const unsigned recycled = twfRecycleCount();
    tunnelPrevDownstreamEst(path[kB], root);

    const unsigned delivered = kTunnelDispatchQuantum - 3;
    const unsigned pending   = kBurstCount - delivered;
    twfRequire(burst_received == delivered && lineRunnableEventCount(root) == pending &&
                   root->backlog_count == pending && lineQueuedPayloadCount(root, true) == pending &&
                   twfWorkerRunnableCount(env) == 1 && wloopDeferPending(&env->worker.dispatch.wake) &&
                   twfLineRefCount(root) == 3,
               "the first turn lost queued events or its wakeup");
    twfRequireEqualText(events.seq, "ixB", "companion failed to finish during the opening pass");
    twfRequire(! lineIsAlive(other_line) && twfLineRefCount(other_line) == 1,
               "the companion retained work after its close");
    for (unsigned i = 0; i < (pending + kTunnelDispatchQuantum - 1) / kTunnelDispatchQuantum; ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequire(burst_received == kBurstCount && ! lineRunnableEventCount(root) && twfLineRefCount(root) == 2 &&
                   ! bufferbudgetGetUsage(&burst).charge && twfRecycleCount() == recycled + kBurstCount + 1,
               "a turn lost work or retained its charge or buffers");
    twfRequire(twfWorkerRunnableCount(env) == 0 && ! wloopDeferPending(&env->worker.dispatch.wake),
               "drained burst left queued work");
    checkDeath(other_line);
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
    path[kA]->fnEstD     = estDown;
    path[kB]->fnInitU    = initUp;
    path[kB]->fnPayloadU = observeUp;
}

static void caseTransparentAndReuse(wloop_t *loop)
{
    twfSetCase("transition between enqueue and delivery, then reuse the same pooled line");
    events               = (twf_trace_t) {0};
    path[kD]->fnPayloadU = transitionAfterForward;
    path[kE]->fnPayloadU = reflectDown;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'y'));
    checkTransparent(path[kD], l);
    twfRequire(dispatchSlot(l, path[kD])->target == path[kD], "transparent cleanup reset an attached relay");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[]yBCE", "queued delivery or Finish invoked the retired protocol");
    checkDeath(l);

    line_t *fresh = createLine(path[kA]);
#if BYPASS_GENERIC_POOL != 1
    twfRequire(fresh == l, "fixture did not exercise pooled reuse");
#endif
    checkDispatchClear(path[kD], fresh);
    tunnelNextUpstreamInit(path[kA], fresh);
    wloopProcessEvents(loop, 0);
    twfRequire(lineCanStartWork(fresh, path[kA]), "stale work closed a reused line");
    closeHere(path[kA], fresh);
    twfRequireEqualText(events.seq, "[]yBCEBCDE", "stale events or participant state survived reuse");
    checkDeath(fresh);
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kE]->fnPayloadU = respond;
}

static unsigned packet_count;
static unsigned packet_finishes;

static void stopPacketSource(tunnel_t *source, line_t *packet)
{
    discard source;
    twfRequire(lineCanStartWork(packet, source) && packet->is_packet_line, "packet Finish closed its shared line");
    ++packet_finishes;
}

static unsigned packet_cleanups;

static void cleanupDuringPacketBurst(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    twfRequire(reason == kLineCleanupNormal, "companion did not close normally");
    twfRequire(l == other_line && ! lineCanStartWork(l, t), "wrong companion cleanup");
    ++packet_cleanups;
}

static input_result_t queuePacketBurst(tunnel_t *sink, line_t *packet, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    for (unsigned i = 0; i < kBurstCount; ++i)
        tunnelPacketPrevDownstreamPause(sink, packet);
    tunnelPrevDownstreamPayload(sink, packet, buf);
    tunnelPrevDownstreamFinish(sink, packet);
    tunnelPrevDownstreamFinish(sink, packet);
    twfRequire(! packet_count && ! packet_finishes && lineRunnableEventCount(packet) == kBurstCount + 3,
               "packet burst lost or reentered a payload or Finish");
    tunnelCloseFrom(sink, other_line);
    tunnelCloseFrom(sink, other_line);
    twfRequire(! packet_cleanups && lineRunnableEventCount(other_line) == 1,
               "ordered companion cleanup ran inside the packet callback or queued twice");
    return kInputReady;
}

static input_result_t packetReply(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(l->is_packet_line && sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'p' + packet_count &&
                   sbufGetRecalculateChecksum(buf) == (packet_count == 0),
               "deferred packet changed bytes, order or checksum intent");
    ++packet_count;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void sendPacket(tunnel_t *sink, line_t *packet)
{
    sbuf_t *buf = payload(packet, 'p');
    sbufSetRecalculateChecksum(buf, true);
    tunnelUpstreamPayload(sink, packet, buf);
}

static void publishFromNormalLine(tunnel_t *source, line_t *l)
{
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(source), lineGetWID(l));
    sendPacket(source->next, packet);
    tunnelUpstreamPayload(source->next, packet, payload(packet, 'q'));
    twfRequire(packet_count == 0 && lineRunnableEventCount(packet) == 2 && twfLineRefCount(packet) == 2,
               "an idle packet line interrupted the normal callback or lost its reference");
}

static input_result_t queuePacketInputs(tunnel_t *source, line_t *packet, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    /* The source remains active. Replies generated by the transform
     * itself would be canceled when it bypasses its packet slot. */
    tunnelNextUpstreamPayload(source, packet, buf);
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'y'));
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'z'));
    tunnelUpstreamPayload(source->next->next, packet, payload(packet, 'h'));
    return kInputReady;
}

static input_result_t bypassWithWaitingOutput(tunnel_t *t, line_t *packet, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    tunnelBypassLine(t, packet);
    tunnelNextUpstreamPayload(t, packet, buf);
    twfRequire(events.len == 0, "a queued packet header interrupted the forwarding callback");
    return kInputReady;
}

static input_result_t queueBeforePacketBypass(tunnel_t *source, line_t *normal, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(normal, buf);
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(source), lineGetWID(normal));
    /* The normal queue empties first. When the source forwards z, the
     * bypass has already redirected y from the relay to the same sink. */
    tunnelDownstreamEst(source, normal);
    tunnelUpstreamPayload(source, packet, payload(packet, 'z'));
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'y'));
    return kInputReady;
}

static void casePacketOrder(tunnel_t *source, tunnel_t *relay, tunnel_t *sink, line_t *packet)
{
    twfSetCase("a normal-to-packet handoff queues distinct opaque records on an idle packet line");
    line_t *normal = lineCreateForTunnel(source, 0);
    lineRef(normal);
    source->fnEstD   = publishFromNormalLine;
    sink->fnPayloadU = packetReply;
    tunnelDownstreamEst(source, normal);
    twfRequire(packet_count == 2 && twfLineRefCount(packet) == 1, "packet handoff lost a record or leaked a reference");
    tunnelCloseFrom(source, normal);
    twfRequireOwnedLineReclaimed(normal, "normal source of a packet");
    packet_count           = 0;
    source->fnPacketPauseD = countFiller;

    twfSetCase("pending packet input stays behind the bypassed transform's output");
    events             = (twf_trace_t) {0};
    source->fnPayloadD = queuePacketInputs;
    relay->fnPayloadU  = bypassWithWaitingOutput;
    sink->fnPayloadU   = respond;
    sbuf_t      *x      = payload(packet, 'x');
    const size_t charge = sbufGetQueueCharge(x) + tunnelQueuedEventSize();
    tunnelDownstreamPayload(source, packet, x);
    twfRequireEqualText(events.seq, "hxyz", "packet bypass reordered pending inputs behind the forwarded body");
    twfRequire(lineRunnableEventCount(packet) == 0 && twfLineRefCount(packet) == 1,
               "packet handoff retained a delivery");
    const packet_queue_stats_t *up = &getCurrentWorker()->dispatch.packet_queues[true];
    twfRequire(! up->count && ! up->charge && up->peak_count == 4 && up->peak_charge == 4 * charge,
               "packet bypass changed queued storage or double-counted a handoff");
    source->fnPayloadD = packetReply;
}

static input_result_t queuePacketBypassTurn(tunnel_t *source, line_t *packet, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    // Reversing direction queues one full event pass and a final Payload.
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPacketNextUpstreamPause(source, packet);
    tunnelNextUpstreamPayload(source, packet, buf);
    return kInputReady;
}

static void armPacketBypass(tunnel_t *relay, line_t *packet)
{
    if (++filler_count == kTunnelDispatchQuantum)
        twfRequire(tunnelNotifyIdle(relay, packet, true, false) && tunnelRequestTurn(relay, packet, true, false),
                   "packet relay could not request progress");
}

static void bypassFromProgress(tunnel_t *relay, line_t *packet)
{
    twfRequire(tunnelNotified(relay, packet, true, kNotifyTurn) &&
                   tunnelNotifyPending(relay, packet, true, kNotifyIdle) && lineRunnableEventCount(packet) == 1 &&
                   ! tunnelDispatchCanStartBatch(packet),
               "packet bypass did not run between the event pass and its suffix");
    // This turn has no incoming direction. Its upstream output must
    // precede the queued input and survive the relay's retirement.
    tunnelNextUpstreamPayload(relay, packet, payload(packet, 'h'));
    tunnelBypassLine(relay, packet);
}

static input_result_t receiveAfterPacketBypass(tunnel_t *t, line_t *packet, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(! t->next, "packet entered a relay after it bypassed itself in the progress hook");
    // The line is off the worker queue during delivery. Only h has a successor.
    const size_t remaining = events.len == 0 ? 1 : 0;
    twfRequire(lineRunnableEventCount(packet) == remaining &&
                   tunnelDispatchHasRunnableEntries(packet) == (remaining != 0),
               "packet readiness did not follow the undelivered suffix");
    discard consume(packet, buf);
    return kInputReady;
}

static void casePacketProgressBypass(twf_worker_env_t *env)
{
    twfSetCase("a packet progress hook bypasses a relay with a queued suffix and an idle notification");
    node_t    node   = {.type = (char *) "DispatchPacket", .layer_group = kNodeLayer3};
    tunnel_t *source = tunnelCreate(&node, 0, 0);
    tunnel_t *relay  = tunnelCreate(&node, 0, 0);
    tunnel_t *sink   = tunnelCreate(&node, 0, 0);
    twfRequire(source && relay && sink, "packet progress tunnels unavailable");
    tunnelBind(source, relay);
    tunnelBind(relay, sink);
    source->fnPayloadD        = queuePacketBypassTurn;
    relay->fnPacketPauseU     = armPacketBypass;
    relay->fnPayloadU         = receiveAfterPacketBypass;
    relay->onProtocolProgress = bypassFromProgress;
    sink->fnPayloadU          = receiveAfterPacketBypass;
    tunnel_t       *nodes[]   = {source, relay, sink};
    tunnel_chain_t *chain     = twfChainCreate(nodes, 3, true);
    line_t         *packet    = tunnelchainGetWorkerPacketLine(chain, 0);
    events                    = (twf_trace_t) {0};
    filler_count              = 0;
    tunnelDownstreamPayload(source, packet, payload(packet, 'x'));
    twfRequire(filler_count == kTunnelDispatchQuantum && ! tunnelIsEnabledForLine(relay, packet) && ! events.len,
               "packet progress did not bypass the relay before the next event pass");
    checkDispatchClear(relay, packet);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "hx", "packet progress bypass lost or reordered its output and queued input");
    twfRequire(! tunnelNotifyPending(relay, packet, true, kNotifyIdle), "bypassed relay retained its idle wake");
    checkDispatchClear(sink, packet);
    twfRequirePacketHold(packet);
    twfChainDestroy(chain);
    tunnelDestroy(source);
    tunnelDestroy(relay);
    tunnelDestroy(sink);
}

static void closeBeforeDrain(tunnel_t *t, line_t *l)
{
    discard l;
    markCleanup(t, other_line);
    tunnelCloseFrom(t, other_line);
}

#include "tunnel_dispatch_admission.h"
#include "tunnel_dispatch_boundary.h"
#include "tunnel_dispatch_buffering.h"
#include "tunnel_dispatch_closing.h"
#include "tunnel_dispatch_routes.h"
#include "tunnel_dispatch_slots.h"

// Reuse the grant, budget, route and clock fixtures above.
#include "tunnel_dispatch_input.h"
#include "tunnel_dispatch_managed.h"
#include "tunnel_dispatch_opening.h"
#include "tunnel_dispatch_wake.h"

static void casePacketLimits(bool by_charge)
{
    twfSetCase(by_charge ? "packet queue storage is shared across chains"
                         : "packet queue entries are shared across chains");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    node_t          node = {.type = (char *) "DispatchPacket", .layer_group = kNodeLayer3};
    tunnel_t       *source[2], *sink[2];
    tunnel_chain_t *chain[2];
    line_t         *packet[2];
    for (unsigned i = 0; i < 2; ++i)
    {
        source[i] = tunnelCreate(&node, 0, 0);
        sink[i]   = tunnelCreate(&node, 0, 0);
        twfRequire(source[i] && sink[i], "packet queue endpoints unavailable");
        tunnelBind(source[i], sink[i]);
        source[i]->fnEstD       = tunnelPacketNextUpstreamPause;
        sink[i]->fnPacketPauseU = countFiller;
        sink[i]->fnPayloadU     = i ? respond : receiveGroup;
        source[i]->fnPayloadD   = respond;
        chain[i]                = twfChainCreate((tunnel_t *[]) {source[i], sink[i]}, 2, true);
        packet[i]               = tunnelchainGetWorkerPacketLine(chain[i], 0);
    }

    const packet_queue_stats_t *up       = &env.worker.dispatch.packet_queues[true];
    const packet_queue_stats_t *down     = &env.worker.dispatch.packet_queues[false];
    const unsigned              count    = by_charge ? recordsPerGroup() : kPacketQueueMaxEntries;
    const size_t                overhead = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment;
    const size_t                charge   = by_charge ? kPacketQueueMaxCharge : count * (overhead + kCpuLineCacheSize);
    events                               = (twf_trace_t) {0};
    filler_count                         = 0;
    wloopEnterOperation();
    // The reversed Pause leaves a backlog for every following packet in the batch.
    tunnelDownstreamEst(source[0], packet[0]);
    if (by_charge)
    {
        // Even the first empty packet can retain more than the entire allowance.
        tunnelNextUpstreamPayload(source[0], packet[0], queuedAllocation(kPacketQueueMaxCharge, 0));
        twfRequire(up->drops == 1 && ! up->peak_count && ! up->peak_charge && twfRecycleCount() == 1,
                   "oversized packet entered the queue or escaped recycling");
    }
    const uint64_t dropped  = up->drops;
    const unsigned recycled = twfRecycleCount();
    for (unsigned i = 0; i < count; ++i)
    {
        const size_t capacity = i ? kCpuLineCacheSize : charge - count * overhead - (count - 1) * kCpuLineCacheSize;
        tunnelNextUpstreamPayload(source[0], packet[0], queuedAllocation(capacity, 0));
    }
    twfRequire(up->count == count && up->charge == charge && up->drops == dropped && twfRecycleCount() == recycled,
               "packet queue rejected an exact fit or charged controls");

    // An idle path can still deliver inline. Once its own control is queued,
    // a new packet in the full direction must be discarded exactly once.
    tunnelNextUpstreamPayload(source[1], packet[1], payload(packet[1], 'i'));
    twfRequireEqualText(events.seq, "i", "a full worker queue blocked an inline packet");
    tunnelDownstreamEst(source[1], packet[1]);
    sbuf_t *extra = payload(packet[1], 'x');
    tunnelNextUpstreamPayload(source[1], packet[1], extra);
    twfRequire(up->count == count && up->charge == charge && up->drops == dropped + 1 &&
                   twfRecycleCount() == recycled + 2,
               "excess packet escaped the worker limit or lost ownership");
    twfRequireLastRecycle(extra, env.pool, "dispatcher recycled the wrong packet");
    tunnelPrevDownstreamPayload(sink[1], packet[1], payload(packet[1], 'r'));
    twfRequire(down->count == 1 && ! down->drops, "one full packet direction blocked the other");
    wloopLeaveOperation(env.loop);
    for (unsigned i = 0; i <= count / kTunnelDispatchQuantum && wloopDeferPending(&env.worker.dispatch.wake); ++i)
        discard wloopProcessEvents(env.loop, 0);
    twfRequire(filler_count == 2 && ! up->count && ! up->charge && ! down->count && ! down->charge &&
                   twfRecycleCount() == recycled + count + 3,
               "packet queue lost a control or retained storage after delivery");
    twfRequireEqualText(events.seq, "ir", "packet overflow changed reverse delivery");

    wloopEnterOperation();
    tunnelDownstreamEst(source[1], packet[1]);
    tunnelNextUpstreamPayload(source[1], packet[1], payload(packet[1], 'a'));
    twfRequire(up->count == 1 && up->drops == dropped + 1, "packet queue failed to recover");
    wloopLeaveOperation(env.loop);
    twfRequireEqualText(events.seq, "ira", "recovered packet was not delivered");
    for (unsigned i = 0; i < 2; ++i)
    {
        twfRequirePacketHold(packet[i]);
        twfChainDestroy(chain[i]);
        tunnelDestroy(source[i]);
        tunnelDestroy(sink[i]);
    }
    twfWorkerEnvTeardown(&env);
}

static void casePacketAndStop(twf_worker_env_t *env)
{
    twfSetCase("mixed packet and normal line fixture");
    node_t    node   = {.type = (char *) "DispatchPacket", .layer_group = kNodeLayer3};
    tunnel_t *source = tunnelCreate(&node, 0, 0);
    tunnel_t *first  = tunnelCreate(&node, 0, 0);
    tunnel_t *relay  = tunnelCreate(&node, 0, 0);
    tunnel_t *sink   = tunnelCreate(&node, 0, 0);
    twfRequire(source != NULL && first != NULL && relay != NULL && sink != NULL, "packet tunnels unavailable");
    tunnelBind(source, first);
    tunnelBind(first, relay);
    tunnelBind(relay, sink);
    source->fnPayloadD      = packetReply;
    source->fnFinishD       = stopPacketSource;
    tunnel_t       *nodes[] = {source, first, relay, sink};
    tunnel_chain_t *chain   = twfChainCreate(nodes, 4, true);
    line_t         *packet  = tunnelchainGetWorkerPacketLine(chain, 0);
    twfRequirePacketHold(packet);
    casePacketOrder(source, first, sink, packet);
    twfSetCase("packet bytes, persistent lifetime and pending work at quiescence");
    sink->fnPayloadU    = queuePacketBurst;
    sink->onLineCleanup = cleanupDuringPacketBurst;
    other_line          = lineCreateForTunnel(sink, 0);
    lineRef(other_line);
    filler_count = 0;
    const packet_queue_stats_t *down = &env->worker.dispatch.packet_queues[false];
    twfRequire(! down->peak_count && ! down->peak_charge, "inline packets entered the queue totals");
    sendPacket(sink, packet);
    twfRequire(down->count == 1 && down->peak_count == 1 && down->charge == down->peak_charge,
               "packet controls contributed to Payload peaks");
    twfRequire(lineRunnableEventCount(packet) == kBurstCount + 3 - (kTunnelDispatchQuantum - 1) &&
                   twfLineRefCount(packet) == 2,
               "pending packet events must share one reference in addition to the chain's reference");
    for (unsigned i = 0; i <= kBurstCount / kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake);
         ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequire(filler_count == kBurstCount && packet_count == 1 && packet_finishes == 2 && twfLineRefCount(packet) == 1,
               "large packet queue dropped data, coalesced Finish or retained references");
    twfRequire(packet_cleanups == 1 && ! lineIsAlive(other_line), "lost or repeated companion cleanup");
    twfRequire(! down->count && ! down->charge, "delivered packet retained its queue charge");
    twfRequireOwnedLineReclaimed(other_line, "queued cleanup behind packet burst");
    other_line       = NULL;
    packet_count     = 0;
    sink->fnPayloadU = yieldAfterBatch;
    sendPacket(sink, packet);
    twfRequire(packet_count == 0 && twfLineRefCount(packet) == 2, "reply did not wait for the next turn");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1, "packet delivery failed to settle after a yield");
    twfSetCase("a packet bypass preserves sink order after a different line drains");
    relay->fnPayloadU = yieldAfterBatch;
    sendPacket(relay, packet);
    twfRequire(lineRunnableEventCount(packet) == 1, "expected a generated reply waiting for delivery");
    events             = (twf_trace_t) {0};
    line_t *normal     = twfObservedLine(source);
    source->fnPayloadD = queueBeforePacketBypass;
    source->fnEstD     = estDown;
    sink->fnPayloadU   = respond;
    tunnelDownstreamPayload(source, normal, payload(normal, 'q'));
    twfRequire(lineRunnableEventCount(normal) == 1 && lineRunnableEventCount(packet) == 3,
               "expected a queued Est and two upstream packets behind the reply");
    tunnelBypassLine(relay, packet);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "eyz", "a fresh packet forward overtook the bypassed relay's queued input");
    twfRequire(! tunnelIsEnabledForLine(relay, packet) && packet_count == 1 && twfLineRefCount(packet) == 1,
               "bypassing a packet transform leaked or delivered its stale reply");
    twfRequire(! down->count && ! down->charge, "canceled reply retained its queue charge");
    tunnelCloseFrom(source, normal);
    twfReleaseObservedLine(normal);

    twfSetCase("a partial reader alone stays visible to worker drain");
    path[kC]->fnPayloadU = collectPrefix;
    line_t *partial      = inputLine(kAddressContextTransportTcp);
    tunnelNextUpstreamPayload(path[kB], partial, segment("ab"));
    twfRequire(lineInputCost(partial, true).charge && ! lineQueuedPayloadCount(partial, true) &&
                   ! tunnelInputHeld(path[kC], partial, true),
               "partial input was queued or gated");
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("pending work at quiescence");
    source->fnPayloadD     = packetReply;
    source->fnPacketPauseD = countFiller;
    sink->fnPayloadU       = yieldAfterBatch;
    sendPacket(sink, packet);
    // The queued reply and this empty, larger allocation both survive until drain.
    sbuf_t      *empty = bufferpoolGetLargeBuffer(lineGetBufferPool(packet));
    const size_t total = down->charge + sbufGetQueueCharge(empty) + tunnelQueuedEventSize();
    tunnelDownstreamPayload(source, packet, empty);
    twfRequire(down->count == 2 && down->charge == total, "empty packet lost its backing allocation charge");
    line_t *active_branch;
    line_t *branch_line = branchBeforeDrain(&active_branch);
    // A pending packet wake leaves an ordered close waiting at quiescence.
    outer_line = createLine(path[kA]);
    other_line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], outer_line);
    tunnelNextUpstreamInit(path[kA], other_line);
    path[kB]->fnEstD = closeBeforeDrain;
    tunnelPrevDownstreamEst(path[kC], outer_line);
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
    twfRequire(! lineCanStartWork(other_line, path[kB]) && lineRunnableEventCount(other_line) == 1,
               "missing queued close at quiescence");
    checkProtectedState(path[kB], other_line);
    makeTransparent(path[kD], other_line);
    checkTransparent(path[kD], other_line);
    line_t                *late    = prepareSelectedGate();
    line_t                *queued  = grantBeforeDrain();
    boundary.packet_owner          = source;
    admission_trace_t      grant   = {0};
    line_t                *parked  = parkBeforeDrain(&grant);
    line_t                *rejecting = openingLine(true);
    wloopInvokeControlCallback(env->loop, rejectFromControl, rejecting);
    wloopInvokeControlCallback(env->loop, registerShutdownDecisions, packet);
    tunnelDispatchQuiesce(&env->worker);
    twfRequire(! tunnelNotifyPending(path[kA], parked, true, kNotifyDelivery) &&
                   ! tunnelNotifyPending(source, packet, true, kNotifyDelivery) &&
                   ! tunnelNotifyPending(path[kA], outer_line, true, kNotifyTurn) &&
                   ! tunnelNotifyPending(path[kA], other_line, true, kNotifyTurn) &&
                   ! tunnelRequestTurn(path[kA], outer_line, true, false),
               "quiescence retained or readmitted a notification");
    closeHere(path[kA], outer_line);
    twfRequire(outer_line->aborting && lineRunnableEventCount(packet) == 2 && lineRunnableEventCount(other_line) == 1,
               "local close ran unrelated queue cleanup before worker drain");
    events = (twf_trace_t) {0};
    tunnelDispatchDrain(&env->worker);
    twfRequire(! down->count && ! down->charge && down->peak_count == 2 && down->peak_charge == total,
               "worker drain leaked queued packet storage or lost its peaks");
    twfRequire(rejecting->failure.cause == kLineFailureConnect &&
                   rejecting->failure.abort_cause == kLineFailureShutdown && ! lineIsAlive(rejecting),
               "table drain reported a deadline or ran a pending rejection");
    checkDeath(rejecting);
    twfRequire(! lineIsAlive(partial) && partial->aborting && ! lineInputCost(partial, true).charge,
               "worker drain missed a partial reader");
    checkDeath(partial);
    branchAfterDrain(branch_line, active_branch);
    twfRequire(admission.marker && ! admission.commits && ! admission.entries && admission.settlements == 1,
               "Stop committed or leaked a queued grant");
    checkDeath(queued);
    twfRequire(! grant.commits && ! grant.delivered && grant.settlements == 1, "Stop lost a parked delivery");
    checkDeath(parked);
    twfRequireEqualText(events.seq, "k", "drain delivered Finish or lost a queued destructor");
    for (unsigned i = 0; i < kCount; ++i)
        checkRetired(path[i], other_line);
    checkDeath(outer_line);
    checkDeath(other_line);
    outer_line = other_line = NULL;
    closeSelectedGate(late);
    twfRequirePacketHold(packet);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1,
               "drain delivered a stale reply or released the chain's reference");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(source);
    tunnelDestroy(first);
    tunnelDestroy(relay);
    tunnelDestroy(sink);
}

int main(void)
{
    casePacketLimits(false);
    casePacketLimits(true);
    caseManagedFlow();
    caseLoopClosedBeforeDispatchQuiesce();
    caseEmptyGateDrain();
    caseUnchosenBackEdge(false);
    caseUnchosenBackEdge(true);
    twfSetCase("linear path admission");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    node_t node = {.type = (char *) "DispatchTest", .layer_group = kNodeLayer4};
    for (uint16_t i = 0; i < kCount; ++i)
    {
        tunnel_t *t = tunnelCreate(&node, 0, sizeof(dispatch_state_t));
        twfRequire(t != NULL, "fixture tunnel allocation failed");
        path[i] = t;
        if (i != kA)
            tunnelBind(path[i - 1], t);
        t->onLineCleanup = cleanup;
        t->fnInitU       = initUp;
        t->fnFinishU     = finishUp;
        t->fnFinishD     = finishDown;
        t->fnPayloadD    = payloadDown;
    }
    path[kA]->fnEstD     = estDown;
    path[kB]->fnPayloadU = observeUp;
    path[kE]->fnPayloadU = respond;
    // The A -> B -> C -> D -> E path visits slots in both index directions.
    tunnel_t       *nodes[] = {path[kD], path[kA], path[kE], path[kB], path[kC]};
    tunnel_chain_t *chain   = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
    caseInlineInit();
    caseFifo();
    caseSelfReplay(&env);
    caseBusyAncestor(&env);
    caseBusyLifecycle();
    caseDirectionalRoutes(IP_PROTO_UDP);
    caseDirectionalRoutes(IP_PROTO_TCP);
    caseReceiverOrder();
    caseTransparentReplay(&env);
    caseCrossLine();
    caseNestedTransition();
    caseIndependentCleanup();
    caseHeaderBeforeBody(&env);
    caseNestedOutput(&env, kNestedPayload, false);
    caseNestedOutput(&env, kNestedEst, false);
    caseNestedOutput(&env, kNestedPayload, true);
    caseNestedOutput(&env, kNestedEst, true);
    caseNestedOutput(&env, kNestedClose, false);
    caseNestedOutput(&env, kNestedClose, true);
    caseNestedOutput(&env, kNestedTransparency, true);
    caseNestedOutput(&env, kNestedTransparency, false);
    caseFinishBehindHeader();
    caseTransparentOrder(&env, false);
    caseTransparentOrder(&env, true);
    caseQueuedHeader(&env);
    caseTransparentWhileForwarding(&env, true);
    caseTransparentWhileForwarding(&env, false);
    caseReverseThenForward();
    caseMiddleCreator();
    caseOrderedClose(&env);
    caseCheckedPayload(&env);
    caseInlineRelay();
    caseSharedCursor(&env);
    caseRecordInput();
    caseSplitCharge();
    caseEmptyFinish(&env);
    caseDiscardBorrowedInput();
    caseConcurrentWakes(&env);
    caseCopiedGrant();
    caseNestedWatermarks();
    casePartialDirections();
    caseInputRefusal();
    caseProtectedWakes(&env);
    caseWakeFinish(&env);
    caseBothBudgetsFull(&env);
    caseHeldHandoff(&env);
    caseDescriptorCopy();
    caseDirectionalLimits(&env);
    caseFullPayloadControls(&env);
    caseControlLimit(&env);
    caseTransfers();
    caseProducerWatermarks(&env);
    caseLinkedProducer(&env);
    caseOutputSealed();
    caseClosingClock(&env);
    caseOpeningFailure(&env);
    caseDeferredFinish(&env);
    caseDrainPeerLoss(&env);
    casePendingInitCompletion(&env);
    caseFinishObservation(&env);
    caseParkedTransition(&env);
    caseFailedFinish(&env);
    caseCompetingCloses(&env);
    caseCleanupAfterOverflow(&env);
    caseBlockedGrant();
    caseInputDrained(&env);
    caseSilentReblock(&env);
    caseBlockedDatagrams();
    caseBlockedReplay(&env);
    caseReblockAcrossYield(&env);
    caseSerialGates(&env);
    caseQueuedHandoff();
    caseReceiverPromotion(&env);
    caseQueuedFinish(&env);
    caseDeferredPredecessor(&env);
    caseParkedPredecessor(&env);
    caseFinishBehindInit(&env);
    caseCloseInit();
    caseClosePayload();
    caseIndependentLoss(&env, true);
    caseIndependentLoss(&env, false);
    caseYield(&env);
    caseSharedProgress(&env);
    caseCallbackQuanta(&env);
    caseDetachedClose(&env);
    caseFeedbackAcrossClose(&env, kCloseDuringFifo);
    caseFeedbackAcrossClose(&env, kCloseDuringFeedback);
    caseFeedbackAcrossClose(&env, kFeedbackOnly);
    caseDecisionAfterByteLimit(&env);
    caseSocketAndFifo(&env);
    caseDirectDeliveryExit(&env);
    caseDatagramRoute(&env);
    caseLargeBacklog(&env);
    caseTransparentAndReuse(env.loop);
    caseBranchRoutes(&env);
    casePacketProgressBypass(&env);
    casePacketAndStop(&env);
    twfChainDestroy(chain);
    for (unsigned i = 0; i < kCount; ++i)
        tunnelDestroy(path[i]);
    twfWorkerEnvTeardown(&env);
    return 0;
}
