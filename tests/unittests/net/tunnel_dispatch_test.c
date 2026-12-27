/*
 * Covers: managed normal lines on one event worker, including upstream Init, downstream Est
 * and reversals of Pause, Resume, Payload and Finish. A -> B -> C -> D -> E uses indexed slots
 * and line pools. Calls to another line in either direction wait until the
 * current traversal returns. Self and ancestor calls wait for their own slot.
 * Also exercises transparent forwarding, protected cleanup, a large backlog, yield,
 * packet route snapshots and drain.
 * Checks: brackets mark an active frame, lowercase letters record events
 * at their destinations, and capital letters identify recipients of Finish.
 * CTest: waterwall.tunnel_dispatch_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"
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

static void payloadDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(lineTunnelIsAttached(l, t) && *(uint8_t *) lineGetState(l, t), "payload reached a retired slot");
    if (t->prev != NULL)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }
    if (consume(l, buf) == 'a')
    {
        tunnelNextUpstreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, path[kB]) && lineRunnableEventCount(other_line) == 1,
                   "the idle companion's upstream Init interrupted the downstream payload");
        tunnelNextUpstreamPayload(t, l, payload(l, 'x'));
    }
}

static void observeUp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelNextUpstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
}

static void estDown(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t), "Est reached a retired slot");
    twfRecord(&events, 'e');
}

static void recordPause(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t), "Pause reached a retired slot");
    twfRecord(&events, 'p');
}

static void resumeDown(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t), "Resume reached a retired slot");
    twfRecord(&events, 'r');
}

static void respond(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (consume(l, buf) != 'q')
        return;

    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPause(t, l);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'a'));
    tunnelPrevDownstreamResume(t, l);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'b'));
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
    // The companion rotates ahead of Resume. Same-line b stays ahead of x.
    twfRequireEqualText(events.seq, "[q]epairb[x]", "wrong companion Init or same-line reversal order");
    path[kE]->fnInitU = initUp;
    closeHere(path[kE], other_line);
    checkDeath(other_line);
    other_line = NULL;
    twfRequire(lineCanStartWork(l, path[kA]), "closing a separate line closed the original");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[q]epairb[x]DCBABCDE", "Finish reflected or skipped a live participant");
    checkDeath(l);
}

static bool request_close;
static bool replay_pause;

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

static void signalCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(l == outer_line, "Pause reached the wrong C");
    tunnelNextUpstreamPause(t, other_line);
    tunnelPrevDownstreamPause(t, other_line);
    twfRequire(lineRunnableEventCount(other_line) == 2, "one direction entered the idle companion");
}

static void replayBeforeSending(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    if (replay_pause)
        tunnelUpstreamPause(t, l);
    else
        tunnelNextUpstreamPause(t, l);
    checkProtectedState(t, l);
    twfRequire(lineCanStartWork(l, t), "a submitted Pause closed admission before delivery");
    if (replay_pause)
        twfRequire(lineRunnableEventCount(l) == 1, "self-Pause entered its busy receiver");
    tunnelNextUpstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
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

/* B(x) optionally replays B.Pause on this same slot. C submits in both
 * directions to an idle L2. Only after x can B on L2 request cleanup on L1. */
static void caseCrossLine(void)
{
    twfSetCase("a companion cannot intervene during a direct or replayed Pause");
    path[kB]->fnPayloadU = replayBeforeSending;
    path[kB]->fnPauseD   = retireFromCompanion;
    path[kC]->fnPauseU   = signalCompanion;
    path[kC]->fnResumeU  = resumeDown;
    path[kD]->fnPauseU   = recordPause;
    for (unsigned i = 0; i < 4; ++i)
    {
        events        = (twf_trace_t) {0};
        request_close = (i & 1) != 0;
        replay_pause  = (i & 2) != 0;
        outer_line    = createLine(path[kA]);
        other_line    = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnelNextUpstreamInit(path[kA], other_line);
        tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequireEqualText(
            events.seq, request_close ? "[x]pbkrCDEA" : "[x]pbk", "companion ran early, dropped x or repeated cleanup");
        checkRetiredB();
        closeHere(path[kA], other_line);
        checkDeath(other_line);
        other_line = NULL;
    }
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnPauseD   = tunnelDefaultDownstreamPause;
    path[kC]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kC]->fnResumeU  = tunnelDefaultUpstreamResume;
    path[kD]->fnPauseU   = tunnelDefaultUpstreamPause;
}

static void completeForeignWork(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    twfRecord(&events, '[');
    lineReuseBuffer(l, buf);
    // A shared library can report D's result on another line from inside this call.
    markCleanup(path[kD], other_line);
    if (request_close)
        tunnelCloseFrom(path[kD], other_line);
    else
        tunnelFailLine(path[kD], other_line);
    twfRequire(lineIsAlive(other_line) && ! lineCanStartWork(other_line, path[kD]),
               "a foreign frame lost or ran another owner's close");
    twfRecord(&events, ']');
}

static void caseCloseFromForeignFrame(void)
{
    twfSetCase("an owner ends its own line while a different tunnel is on the stack");
    path[kB]->fnPayloadU = completeForeignWork;
    for (unsigned i = 0; i < 2; ++i)
    {
        events        = (twf_trace_t) {0};
        request_close = i == 0;
        outer_line    = createLine(path[kA]);
        other_line    = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnelNextUpstreamInit(path[kA], other_line);
        tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequire(events.len > 2 && memcmp(events.seq, "[]k", 3) == 0, "cleanup did not wait for the active callback");
        checkDeath(other_line);
        other_line = NULL;
        twfRequire(lineIsAlive(outer_line), "the active line was closed with its companion");
        closeHere(path[kA], outer_line);
        checkDeath(outer_line);
        outer_line = NULL;
    }
    path[kB]->fnPayloadU = observeUp;
}

static void nestedRetirement(tunnel_t *t, line_t *l)
{
    twfRequire(l == outer_line && l->lifetime_holds == 1, "self-directed Pause nested inside Payload");
    markCleanup(t, l);
    if (request_close)
        tunnelCloseFrom(t, l);
    else
        tunnelMakeTransparent(t, l);
}

static void caseNestedTransition(void)
{
    twfSetCase("self-Pause requests close or transparency after the Payload returns");
    path[kB]->fnPayloadU = replayBeforeSending;
    path[kB]->fnPauseU   = nestedRetirement;
    replay_pause         = true;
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
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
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
        path[kC]->fnInitU    = replyDuringCleanup;
        close_during_cleanup = close_requested != 0;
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
static void sendHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpstreamPayload(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
}

static void observeDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelPrevDownstreamPayload(t, l, buf);
    checkProtectedState(t, l);
    twfRecord(&events, ']');
}

static void sendBodyAndClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    observeDown(t, l, buf);
    closeHere(t, l);
}

static void closeOnHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(consume(l, buf) == 'h', "receiver saw a body before its header");
    closeHere(t, l);
}

static void transitionOnHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(consume(l, buf) == 'h', "transparent receiver ran the protocol a second time");
    makeTransparent(t, l);
}

static void sendInterleavedHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpstreamPayload(t, l, buf);
    // The other line must wait. Its reply can run between headers once we return.
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'o'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownstreamResume(t, l);
}

static void interleavedReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l == other_line)
        tunnelDownstreamPayload(path[kB], l, buf);
    else
        tunnelPrevDownstreamPayload(t, l, buf);
}

static void sendThreeHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sendHeader(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownstreamPayload(t, l, payload(l, 'j'));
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

static void startOtherOnPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    tunnelNextUpstreamInit(t, other_line);
}

static void transitionAfterForward(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpstreamPayload(t, l, buf);
    makeTransparent(t, l);
}

static void sendManyHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpstreamPayload(t, l, buf);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
}

static void sendHeaderAtTurnLimit(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    /* B receives x on the last event of this turn. Its forward returns
     * with both h and x queued before A can start the companion. */
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamResume(t, l);
    sendHeader(t, l, buf);
}

static bool companion_started;

static void startOnHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (consume(l, buf) == 'h' && ! companion_started)
    {
        companion_started = true;
        tunnelNextUpstreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, t->next), "the header was interrupted by a companion Init");
    }
}

static void sendLaterPayload(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    tunnelPrevDownstreamPayload(t, outer_line, payload(outer_line, 'y'));
}

static void sendLaterResume(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    tunnelPrevDownstreamResume(t, outer_line);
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

static void sendTwoHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sendHeader(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'j'));
}

static void replyWithPause(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    tunnelPrevDownstreamPause(t, l);
}

typedef enum
{
    kNestedPayload,
    kNestedResume,
    kNestedTransparency,
    kNestedClose
} nested_output_t;

/* B is forwarding x (or Pause) to A behind an earlier header. A starts
 * a companion from that header. Its Init may submit y or request cleanup
 * on the first line. Neither may overtake the body or reenter the header. */
static void caseNestedOutput(twf_worker_env_t *env, nested_output_t output, bool across_yield)
{
    const bool signals = output == kNestedResume;
    companion_started  = false;
    twfSetCase(signals ? "Resume during a header must follow the waiting Pause"
                       : "output during a header must follow the waiting body");
    events     = (twf_trace_t) {0};
    outer_line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], outer_line);
    other_line           = createLine(path[kA]);
    path[kA]->fnPayloadD = startOnHeader;
    path[kB]->fnInitU    = signals ? sendLaterResume : sendLaterPayload;
    path[kB]->fnPayloadU = across_yield ? sendManyHeaders : sendHeader;
    path[kB]->fnPayloadD = observeDown;
    path[kC]->fnPayloadU = signals ? replyWithPause : tunnelPrevDownstreamPayload;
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
    const char *expected = signals ? (across_yield ? "hhpr" : "hipr") : (across_yield ? "hhxy" : "[]hixy");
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
    path[kD]->fnPayloadU = tunnelPrevDownstreamPayload;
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
    twfRequireEqualText(events.seq, "[][]hoidDEBA", "an unrelated line ran inside the current traversal");
    checkDeath(l);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    other_line           = NULL;
    path[kD]->fnPayloadU = tunnelPrevDownstreamPayload;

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

static void queueUpstreamHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
    tunnelNextUpstreamPayload(t, l, payload(l, 'h'));
}

static void closeWithoutBody(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard consume(l, buf);
    closeHere(t, l);
}

static void caseFinishBehindHeader(void)
{
    twfSetCase("upstream Finish must deliver older output before reaching the connector");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadD = queueUpstreamHeader;
    path[kB]->fnPayloadD = tunnelNextUpstreamPayload;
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
    path[kD]->fnPayloadU = tunnelPrevDownstreamPayload;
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

static unsigned pause_count;

static void countPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++pause_count;
}

static unsigned       preliminary_pauses;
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
static unsigned     withdrawals;

static void observeWithdrawal(tunnel_t *t, line_t *l)
{
    twfRequire(! tunnelCanSend(t, l, t == path[kA]), "Resume reached a live edge during close");
    ++withdrawals;
}

static void forwardAfterPauses(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelPrevDownstreamPause(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
}

static void queueHeaderDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    forwardAfterPauses(t, l, buf);
    tunnelPrevDownstreamPayload(t, l, payload(l, 'h'));
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
}

static void queueHeaderUp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelNextUpstreamPause(t, l);
    queueUpstreamHeader(t, l, buf);
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
}

static void sendReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const bool               upstream     = t == path[kA];
    TunnelFlowRoutinePayload send_payload = upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload;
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
}

static void transitionAfterReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
    makeTransparent(t, l);
}

static void consumeHandshake(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(sbufGetLength(buf) == 1 && *sbufGetRawPtr(buf) == 'q', "relay received data before its handshake");
    lineReuseBuffer(l, buf);
    makeTransparent(t, l);
}

static void replyThenFinish(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
}

static void finishWithoutReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    closeHere(t, l);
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
        end->fnResumeU      = observeWithdrawal;
        path[kA]->fnResumeD = observeWithdrawal;
        if (upstream)
        {
            end->fnPauseU         = countPause;
            end->fnPayloadU       = respond;
            end->prev->fnPayloadD = queueHeaderUp;
            path[kB]->fnPayloadU  = single ? transitionAfterForward : consumeHandshake;
            path[kA]->fnPayloadD  = sendReply;
        }
        else
        {
            path[kA]->fnPauseD    = countPause;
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
                finish_reply       = finish != 0;
                events             = (twf_trace_t) {0};
                preliminary_pauses = turn_limits[j];
                pause_count = withdrawals = 0;
                line_t *l          = createLine(path[kA]);
                tunnelNextUpstreamInit(path[kA], l);
                sbuf_t *request = payload(l, single ? 'x' : 'q');
                if (upstream)
                    tunnelPrevDownstreamPayload(end, l, request);
                else
                    tunnelNextUpstreamPayload(path[kA], l, request);
                twfRequire(pause_count == preliminary_pauses, "lost a preliminary signal");
                if (preliminary_pauses != 0)
                {
                    twfRequire(wloopDeferPending(&env->worker.dispatch.wake), "expected a yield during the reply");
                    if (single && preliminary_pauses == kTunnelDispatchQuantum - 1)
                    {
                        checkTransparent(path[kB], l);
                        twfRequire(lineRunnableEventCount(l) == 3 && twfLineRefCount(l) == (finish_reply ? 4u : 3u),
                                   "header, body and remaining input must share one queue reference");
                    }
                    discard wloopProcessEvents(env->loop, 0);
                }
                const char *expected = finish_reply ? (upstream ? cases[i].up : cases[i].down) : cases[i].open;
                twfRequire(withdrawals == (unsigned) (finish_reply && preliminary_pauses),
                           "missing or repeated pressure withdrawal");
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
        end->fnInitU          = initUp;
        end->fnResumeU        = tunnelDefaultUpstreamResume;
        path[kA]->fnResumeD   = resumeDown;
        end->fnPauseU         = tunnelDefaultUpstreamPause;
        end->fnPayloadU       = tunnelDefaultUpstreamPayload;
        end->prev->fnPayloadD = payloadDown;
        path[kA]->fnPayloadD  = payloadDown;
        path[kA]->fnPauseD    = recordPause;
        path[kB]->fnPayloadU  = observeUp;
    }
}

static void caseQueuedHeader(twf_worker_env_t *env)
{
    twfSetCase("an independent relay sends a header and becomes transparent between worker turns");
    events               = (twf_trace_t) {0};
    path[kA]->fnPauseD   = countPause;
    path[kB]->fnPayloadU = forwardAfterPauses;
    path[kC]->fnInitU    = attach;
    path[kC]->fnPayloadU = replyThenFinish;
    preliminary_pauses   = kTunnelDispatchQuantum;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 2, "reply and Finish must wait for the next turn");
    tunnelPrevDownstreamPayload(path[kB], l, payload(l, 'h'));
    makeTransparent(path[kB], l);
    checkTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "rhxA", "independent transition lost the header");
    checkDeath(l);

    twfSetCase("Finish cannot pass a queued header without a yield");
    events               = (twf_trace_t) {0};
    preliminary_pauses   = 0;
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
    path[kC]->fnPayloadU = tunnelNextUpstreamPayload;
    path[kC]->fnPayloadD = consumeHandshake;
    path[kD]->fnInitU    = attach;
    path[kD]->fnPayloadU = replyThenFinish;
    l                    = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'q'));
    twfRequireEqualText(events.seq, "hA", "a second transition lost the pending header");
    checkDeath(l);
    path[kA]->fnPauseD   = recordPause;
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
        tunnelPrevDownstreamPause(t, l);
    tunnelPrevDownstreamResume(t, l);
}

/* B is waiting to start C. Leave one downstream Resume pending across a
 * real worker yield so even a new upstream traversal must join the FIFO. */
static line_t *createBackloggedLine(twf_worker_env_t *env)
{
    pause_count        = 0;
    path[kA]->fnPauseD = countPause;
    path[kB]->fnInitU  = holdInitAtB;
    line_t *l          = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequire(pause_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 &&
                   wloopDeferPending(&env->worker.dispatch.wake),
               "Resume did not span a worker turn");
    path[kA]->fnPauseD = recordPause;
    path[kB]->fnInitU  = initUp;
    return l;
}

static void queueStartAndData(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    twfRecord(&events, '[');
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'y'));
    twfRecord(&events, ']');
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
    twfRequireEqualText(events.seq, "[]rixy", "pending output jumped ahead of the transition");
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

static void reverseThenForward(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPause(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
    tunnelPrevDownstreamResume(t, l);
}

static void reverseThenInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    tunnelPrevDownstreamPause(t, l);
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
    twfRequireEqualText(events.seq, "[u]pr", "a reverse Pause delayed synchronous upstream output");
    closeHere(path[kA], l);
    checkDeath(l);
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("upstream Init after a reverse Pause must run before local close");
    events            = (twf_trace_t) {0};
    path[kB]->fnInitU = reverseThenInit;
    l                 = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "CDEA", "late Init, stale pressure or missing Finish");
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
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelPrevDownstreamEst(t, other_line);
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    retireB(t, other_line);
    twfRequire(other_line->backlog_count == preliminary_pauses + 3 &&
                   lineRunnableEventCount(other_line) == preliminary_pauses + 2 &&
                   ! lineTunnelIsAttached(other_line, t->next),
               "queued cleanup ran before its Init or created multiple FIFO positions");
    const unsigned before = twfRecycleCount();
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, '!'));
    twfRequire(twfRecycleCount() == before + 1 && other_line->backlog_count == preliminary_pauses + 3 &&
                   lineRunnableEventCount(other_line) == preliminary_pauses + 2,
               "a pending cleanup admitted a new producer write");
    twfRecord(&events, ']');
}

static void recordChildPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    checkProtectedState(t->prev, l);
    twfRequire(! lineCanStartWork(l, t->prev), "the queued close reopened before the last delivery");
    discard consume(l, buf);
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

static void submitBeforeHandoff(tunnel_t *t, line_t *l)
{
    /* The input at B or D is older than C's handoff, but the eventual
     * forward to C is newer. It must see C's forwarding defaults. */
    if (t == path[kB])
    {
        tunnelUpstreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelNextUpstreamPause(t, l);
    }
    else
    {
        tunnelDownstreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelPrevDownstreamPause(t, l);
    }
}

static void caseQueuedHandoff(void)
{
    twfSetCase("a new forward cannot pass its receiver's queued cleanup");
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    path[kB]->fnPauseU   = submitBeforeHandoff;
    path[kD]->fnPauseD   = submitBeforeHandoff;
    path[kC]->fnPauseU   = queueHandoff;
    path[kC]->fnPauseD   = queueHandoff;
    path[kD]->fnPayloadD = observeDown;
    path[kC]->fnPayloadU = observeUp;
    path[kC]->fnPayloadD = observeDown;
    for (unsigned up = 0; up < 2; ++up)
    {
        events     = (twf_trace_t) {0};
        other_line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], other_line);
        if (up)
            tunnelNextUpstreamPause(path[kA], l);
        else
            tunnelPrevDownstreamPause(path[kE], l);
        twfRequireEqualText(events.seq, "[]kx", "C ran its old protocol after handing off the slot");
        checkTransparent(path[kC], other_line);
        closeHere(path[kA], other_line);
        checkDeath(other_line);
    }
    closeHere(path[kA], l);
    checkDeath(l);
    other_line           = NULL;
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kD]->fnPauseD   = tunnelDefaultDownstreamPause;
    path[kC]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kC]->fnPauseD   = tunnelDefaultDownstreamPause;
    path[kD]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static void reblockUploadOnResume(tunnel_t *t, line_t *line)
{
    resumeDown(t, line);
    tunnelUnblockUpstreamPayload(t, line);
    twfRequire(lineRunnableEventCount(line) == 6, "reopening the gate missed one of the two uploads");
    tunnelBlockUpstreamPayload(t, line);
}

static void releaseUploadOnReply(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(consume(line, buf) == 'h', "a reply entered the protocol after handoff");
    tunnelUnblockUpstreamPayload(t, line);
}

static void caseReceiverPromotion(twf_worker_env_t *env)
{
    twfSetCase("a reply restores older input and a waiting handoff ahead of another receiver");
    events               = (twf_trace_t) {0};
    path[kC]->fnEstD     = queueHandoff;
    path[kC]->fnResumeD  = reblockUploadOnResume;
    path[kC]->fnPayloadD = releaseUploadOnReply;
    line_t *companion    = createLine(path[kA]);
    other_line           = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], companion);
    tunnelNextUpstreamInit(path[kA], other_line);

    // C blocks x again during Resume. The first Est can still pass.
    // Reply h releases x for good, so x and cleanup precede the second Est.
    wloopEnterOperation();
    tunnelBlockUpstreamPayload(path[kC], other_line);
    tunnelNextUpstreamPayload(path[kB], other_line, payload(other_line, 'x'));
    tunnelPrevDownstreamEst(path[kD], companion);
    tunnelPrevDownstreamResume(path[kD], other_line);
    tunnelPrevDownstreamEst(path[kB], other_line);
    tunnelPrevDownstreamPayload(path[kD], other_line, payload(other_line, 'h'));
    tunnelPrevDownstreamEst(path[kB], other_line);
    tunnelNextUpstreamPayload(path[kB], other_line, payload(other_line, 'y'));
    tunnelPrevDownstreamPayload(path[kD], other_line, payload(other_line, 'z'));
    twfRequire(! events.len && lineRunnableEventCount(other_line) == 5, "wrong runnable count across two receivers");
    wloopLeaveOperation(env->loop);

    twfRequireEqualText(events.seq, "rehxkeyz", "the reopened input or handoff lost its original position");
    checkTransparent(path[kC], other_line);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    closeHere(path[kA], companion);
    checkDeath(companion);
    other_line           = NULL;
    path[kC]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kC]->fnResumeD  = tunnelDefaultDownstreamResume;
    path[kC]->fnPayloadD = payloadDown;
}

static void caseOrderedClose(twf_worker_env_t *env)
{
    twfSetCase("companion Init and output precede a coalesced close or transition");
    path[kB]->fnEstD   = startWriteAndRetire;
    path[kA]->fnEstD   = countPause;
    for (unsigned close = 0; close < 2; ++close)
    {
        request_close = close != 0;
        for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
        {
            events             = (twf_trace_t) {0};
            preliminary_pauses = turn_limits[i];
            pause_count        = 0;
            line_t *l          = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], l);
            other_line        = createLine(path[kA]);
            path[kB]->fnInitU = attach;
            tunnelNextUpstreamInit(path[kA], other_line);
            path[kB]->fnInitU    = initUp;
            path[kC]->fnInitU    = recordOtherInit;
            path[kC]->fnPayloadU = recordChildPayload;
            tunnelPrevDownstreamEst(path[kC], l);
            twfRequire(pause_count == preliminary_pauses, "lost a signal before companion startup");
            if (preliminary_pauses)
            {
                const unsigned pending = preliminary_pauses + 3 - kTunnelDispatchQuantum;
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
    other_line         = NULL;
    path[kB]->fnEstD   = tunnelDefaultDownstreamEst;
    path[kC]->fnPauseU = tunnelDefaultUpstreamPause;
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
        tunnelBlockUpstreamPayload(path[kB], l);
        tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelDownstreamEst(path[kB], l);
        closeHere(path[kA], l);
        tunnelNextUpstreamInit(path[kB], l);
        tunnelUnblockUpstreamPayload(path[kB], l);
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

    twfSetCase("a transparent relay remains the predecessor for a queued Init");
    events = (twf_trace_t) {0};
    l      = createBackloggedLine(env);
    tunnelNextUpstreamInit(path[kB], l);
    makeTransparent(path[kB], l);
    checkTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(lineCanStartWork(l, path[kE]), "transition incorrectly canceled a valid Init");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "rCDE", "Finish did not traverse the transparent slot");
    checkDeath(l);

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
        tunnelDownstreamEst(path[kB], l); // Stays ahead of Finish, unlike a withdrawn Resume.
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

static void startAfterReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
    tunnelNextUpstreamInit(t, l);
    if (transparent_predecessor)
        makeTransparent(t, l);
}

static void forwardThenClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(! lineTunnelIsAttached(l, path[kD]) && lineRunnableEventCount(l) == 1,
               "D's Init did not wait for the worker FIFO");
    tunnelNextUpstreamPayload(t, l, buf);
    closeHere(t, l);
}

static void recordDeferredInit(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t->prev), "D lost its predecessor before Init");
    attach(t, l);
    twfRecord(&events, 'i');
}

static void respondAfterPauses(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelNextUpstreamPause(t, l);
    tunnelNextUpstreamPayload(t, l, buf);
}

/* C replays input toward A while waiting to initialize D. A submits B(x),
 * then C submits D(Init). B forwards x through C and closes. The FIFO
 * must begin with D(Init), D(x), C(Finish), even at a worker yield. */
static void caseFinishBehindInit(twf_worker_env_t *env)
{
    path[kA]->fnPayloadD = respondAfterPauses;
    path[kB]->fnPauseU   = countPause;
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
            preliminary_pauses = turn_limits[i];
            pause_count        = 0;
            tunnelDownstreamPayload(path[kC], l, payload(l, 'x'));
            twfRequire(pause_count == preliminary_pauses, "lost a signal before the pending Init");
            if (preliminary_pauses == kTunnelDispatchQuantum - 1)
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
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadD = payloadDown;
    path[kD]->fnInitU    = initUp;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

static void replyAndClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelPrevDownstreamPause(t, l);
    if (preliminary_pauses)
        tunnelPrevDownstreamEst(t, l); // Sealing the edge cancels only pressure.
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
}

static void replayBehindFinish(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelDownstreamPause(t, l);
    checkProtectedState(t, l);
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 1,
               "late Pause entered or queued on a sealed edge");
    tunnelPrevDownstreamPayload(t, l, buf);
    twfRecord(&events, ']');
}

static void caseQueuedFinish(twf_worker_env_t *env)
{
    twfSetCase("self-directed Pause cannot pull a queued downstream Finish into Payload");
    path[kB]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadU = replyAndClose;
    path[kB]->fnPauseD   = countPause;
    path[kB]->fnPayloadD = replayBehindFinish;
    for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
    {
        events             = (twf_trace_t) {0};
        preliminary_pauses = turn_limits[i];
        pause_count        = 0;
        line_t *l          = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], l);
        tunnelNextUpstreamPayload(path[kA], l, payload(l, 'x'));
        if (wloopDeferPending(&env->worker.dispatch.wake))
            discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(
            events.seq, preliminary_pauses ? "DEe[x]BA" : "DE[x]BA", "close lost Est or interrupted the payload");
        twfRequire(pause_count == 0, "a stale Pause reached a finished slot");
        checkDeath(l);
    }
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kB]->fnPauseD   = tunnelDefaultDownstreamPause;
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

static void sendThenClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
    twfRequire(lineCanStartWork(l, t->prev) && ! lineCanStartWork(l, t), "close changed the wrong slot");
    twfRequire(! lineTunnelIsAttached(l, t) && lineTunnelIsAttached(l, t->prev), "close did not retire the sender");
    // Deliberately probe stale work while the earlier payload and Finish are still queued.
    tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPause(t, l);
    tunnelPrevDownstreamResume(t, l);
    tunnelPrevDownstreamFinish(t, l);
    twfRequire(lineRunnableEventCount(l) == 1 && l->backlog_count == 2, "stale sender added another Finish");
    const uint32_t recycled = twfRecycleCount();
    tunnelPrevDownstreamPayload(t, l, payload(l, '!'));
    twfRequireEqualU32(twfRecycleCount(), recycled + 1, "closed line retained a new payload");
}

static void retireLastOnReply(tunnel_t *owner, line_t *l, sbuf_t *buf)
{
    discard consume(l, buf);
    checkRetired(owner->next, l);
    closeHere(owner, l);
    // The test observer can still inspect metadata after local cleanup. The
    // frame keeps this otherwise empty line alive until the handler returns.
    checkRetired(owner, l);
    twfRequire(l->lifetime_holds == 1 && ! lineHasParticipants(l) && lineIsAlive(l) && ! lineRunnableEventCount(l) &&
                   twfLineRefCount(l) == 3,
               "last retirement released the initial reference inside a flow callback");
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

static void closeAfterBatch(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(t, l);
    tunnelPrevDownstreamPayload(t, l, buf);
    closeHere(t, l);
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
    events             = (twf_trace_t) {0};
    pause_count        = 0;
    tunnel_t *first    = path[endpoint ? kB : kC];
    first->fnPayloadU  = closeAfterBatch;
    path[kA]->fnEstD   = countPause;
    line_t *l          = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    /* Queue an independent owner event first. It runs after the active
     * stack unwinds but before dispatch resumes its older deferred work. */
    independent_loss_t loss = {.line = l, .owner = first->prev};
    lineRef(l);
    twfRequire(wloopDefer(env->loop, &loss.wake, retireOnWorker, &loss), "could not queue independent loss");
    tunnelNextUpstreamPayload(path[kA], l, payload(l, '!'));
    twfRequire(pause_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 && l->backlog_count == 2 &&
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

static void yieldAfterBatch(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (*(const char *) sbufGetRawPtr(buf) == 'n')
    {
        discard consume(l, buf);
        return;
    }
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamPause(t, l);
    tunnelPrevDownstreamPayload(t, l, buf);
}

static void caseYield(twf_worker_env_t *env)
{
    twfSetCase("a fresh read cannot pass a queued write across a worker yield");
    pause_count          = 0;
    events               = (twf_trace_t) {0};
    path[kA]->fnPauseD   = countPause;
    path[kE]->fnPayloadU = yieldAfterBatch;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'o'));
    twfRequire(pause_count == kTunnelDispatchQuantum && lineRunnableEventCount(l) == 1 &&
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

/* B borrows L1 and owns L2. Its input on L1 changes the destination on
 * L2 again before the worker can deliver through the transparent C. */
static void sendCompanionDatagram(tunnel_t *t, line_t *l)
{
    discard l;
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelDownstreamEst(t, other_line);
    routing_context_t *route      = lineGetRoutingContext(other_line);
    char               borrowed[] = "first";
    addresscontextDomainSetConstMem(&route->src_ctx, borrowed, 5);
    twfRequire(addresscontextSetObservedDomain(&route->dest_ctx, (const uint8_t *) "seen", 4), "missing observation");
    route->local_listener_port = 101;
    route->peer_source_port    = 202;
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'u'));
    borrowed[0] = '!';
    addresscontextReset(&route->src_ctx);
    addresscontextDomainSetByString(&route->dest_ctx, "later");
    route->local_listener_port = 303;
    route->peer_source_port    = 404;
}

static void receiveCompanionDatagram(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    routing_context_t *route = lineGetRoutingContext(l);
    twfRequire(l == other_line && t == path[kD] && route->local_listener_port == 101 &&
                   route->peer_source_port == 202 && route->src_ctx.domain != NULL &&
                   strcmp(route->src_ctx.domain, "first") == 0 && ! route->src_ctx.domain_constant &&
                   addresscontextIsIp(&route->dest_ctx) && route->dest_ctx.domain != NULL &&
                   strcmp(route->dest_ctx.domain, "seen") == 0,
               "queued datagram lost its route, observation or borrowed name");
    addresscontextDomainSetByString(&route->dest_ctx, "replacement");
    discard consume(l, buf);
}

static void caseDatagramRoute(twf_worker_env_t *env)
{
    twfSetCase("companion datagram owns its route through yield and retirement");
    path[kB]->fnEstD     = countPause;
    path[kB]->fnPauseU   = sendCompanionDatagram;
    path[kD]->fnPayloadU = receiveCompanionDatagram;
    line_t *root         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], root);
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        const bool cancel        = mode == 2;
        events                   = (twf_trace_t) {0};
        other_line               = createLine(path[kB]);
        routing_context_t *route = lineGetRoutingContext(other_line);
        twfRequire(addresscontextSetIpAddressPortProtocol(&route->dest_ctx, "127.0.0.2", 53, IP_PROTO_UDP),
                   "invalid datagram endpoint");
        if (mode == 1)
            addresscontextSetTransportOffer(&route->dest_ctx, kAddressContextTransportBoth);
        tunnelNextUpstreamInit(path[kB], other_line);
        makeTransparent(path[kC], other_line);
        tunnelNextUpstreamPause(path[kA], root);
        twfRequire(lineRunnableEventCount(other_line) == 1 && twfLineRefCount(other_line) == 3,
                   "datagram lost its line reference across the yield");
        if (cancel)
            closeHere(path[kD], other_line);
        discard wloopProcessEvents(env->loop, 0);
        if (! cancel)
        {
            twfRequireEqualText(events.seq, "u", "lost companion datagram");
            twfRequire(route->src_ctx.domain == NULL && route->dest_ctx.domain != NULL &&
                           strcmp(route->dest_ctx.domain, "later") == 0 && route->local_listener_port == 303 &&
                           route->peer_source_port == 404,
                       "delivery changed the current route");
            closeHere(path[kB], other_line);
        }
        checkDeath(other_line);
    }
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
    path[kB]->fnEstD     = tunnelDefaultDownstreamEst;
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
}

/* Keep more than UINT16_MAX upstream events outstanding even after the
 * first turn. Controls exercise the counts without allocating a buffer
 * for each event. The companion rotates with the burst. */
enum
{
    kBurstPauses = UINT16_MAX + 1U + kTunnelDispatchQuantum
};

static void queueBurst(tunnel_t *t, line_t *l)
{
    for (unsigned i = 0; i < kBurstPauses; ++i)
        tunnelNextUpstreamPause(t, l);
    tunnelNextUpstreamInit(t, other_line);
    tunnelNextUpstreamPayload(t, other_line, payload(other_line, 'x'));
    closeHere(t, other_line);
    twfRequire(lineRunnableEventCount(l) == kBurstPauses && other_line->backlog_count == 3 &&
                   ! lineTunnelIsAttached(other_line, path[kB]) && ! lineCanStartWork(other_line, t),
               "burst lost an event, entered the companion or reopened a closing slot");
}

static void caseLargeBacklog(twf_worker_env_t *env)
{
    twfSetCase("large backlogs retain one ready entry while a new line runs to completion");
    events               = (twf_trace_t) {0};
    pause_count          = 0;
    path[kA]->fnPauseD   = queueBurst;
    path[kB]->fnInitU    = attach;
    path[kB]->fnPauseU   = countPause;
    path[kB]->fnPayloadU = respond;
    line_t *root         = createLine(path[kA]);
    buffer_budget_t burst;
    bufferbudgetInit(&burst, (buffer_budget_cost_t) {SIZE_MAX, kBurstPauses * tunnelQueuedEventSize()});
    twfRequire(lineTryRebindBudget(path[kA], root, true, &burst, SIZE_MAX), "burst budget unavailable");
    tunnelNextUpstreamInit(path[kA], root);
    other_line        = createLine(path[kA]);
    path[kB]->fnInitU = recordOtherInit;
    tunnelPrevDownstreamPause(path[kB], root);

    const unsigned delivered = kTunnelDispatchQuantum - 3;
    const unsigned pending   = kBurstPauses - delivered;
    twfRequire(pause_count == delivered && lineRunnableEventCount(root) == pending && root->backlog_count == pending &&
                   twfWorkerRunnableCount(env) == 1 && wloopDeferPending(&env->worker.dispatch.wake) &&
                   twfLineRefCount(root) == 3,
               "the first turn lost queued events or its wakeup");
    twfRequireEqualText(events.seq, "ixB", "companion failed to finish during the opening pass");
    twfRequire(! lineIsAlive(other_line) && twfLineRefCount(other_line) == 1,
               "the companion retained work after its close");
    for (unsigned i = 0; i < (pending + kTunnelDispatchQuantum - 1) / kTunnelDispatchQuantum; ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequire(pause_count == kBurstPauses && ! lineRunnableEventCount(root) && twfLineRefCount(root) == 2 &&
                   ! bufferbudgetGetUsage(&burst).charge,
               "a turn lost work or retained its charge");
    twfRequire(twfWorkerRunnableCount(env) == 0 && ! wloopDeferPending(&env->worker.dispatch.wake),
               "drained burst left queued work");
    checkDeath(other_line);
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnInitU    = initUp;
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    path[kB]->fnPayloadU = observeUp;
}

static void caseTransparentAndReuse(wloop_t *loop)
{
    twfSetCase("transition between enqueue and delivery, then reuse the same pooled line");
    events               = (twf_trace_t) {0};
    path[kD]->fnPayloadU = transitionAfterForward;
    path[kE]->fnPayloadU = tunnelPrevDownstreamPayload;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    tunnelNextUpstreamPayload(path[kA], l, payload(l, 'y'));
    checkTransparent(path[kD], l);
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[]yBCE", "queued delivery or Finish invoked the retired protocol");
    checkDeath(l);

    line_t *fresh = createLine(path[kA]);
#if BYPASS_GENERIC_POOL != 1
    twfRequire(fresh == l, "fixture did not exercise pooled reuse");
#endif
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

static void queuePacketBurst(tunnel_t *sink, line_t *packet, sbuf_t *buf)
{
    for (unsigned i = 0; i < kBurstPauses; ++i)
        tunnelPrevDownstreamPause(sink, packet);
    tunnelPrevDownstreamPayload(sink, packet, buf);
    tunnelPrevDownstreamFinish(sink, packet);
    tunnelPrevDownstreamFinish(sink, packet);
    twfRequire(! packet_count && ! packet_finishes && lineRunnableEventCount(packet) == kBurstPauses + 3,
               "packet burst lost or reentered a payload or Finish");
    tunnelCloseFrom(sink, other_line);
    tunnelCloseFrom(sink, other_line);
    twfRequire(! packet_cleanups && lineRunnableEventCount(other_line) == 1,
               "ordered companion cleanup ran inside the packet callback or queued twice");
}

static void packetReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard                  t;
    const routing_context_t *route = lineGetRoutingContext(l);
    twfRequire(strcmp(route->dest_ctx.domain, "original.test") == 0 && route->peer_source_port == 77 &&
                   route->src_ctx.type_ip && route->src_ctx.domain != NULL &&
                   strcmp(route->src_ctx.domain, "seen") == 0,
               "deferred packet used a later route");
    ++packet_count;
    lineReuseBuffer(l, buf);
}

static void sendPacket(tunnel_t *sink, line_t *packet)
{
    routing_context_t *route = lineGetRoutingContext(packet);
    addresscontextDomainSetByString(&route->dest_ctx, "original.test");
    twfRequire(addresscontextSetIpAddress(&route->src_ctx, "127.0.0.1") &&
                   addresscontextSetObservedDomain(&route->src_ctx, (const uint8_t *) "seen", 4),
               "cannot set packet source");
    route->peer_source_port = 77;
    tunnelUpstreamPayload(sink, packet, payload(packet, 'p'));
    addresscontextDomainSetByString(&route->dest_ctx, "changed.test");
    addresscontextReset(&route->src_ctx);
    route->peer_source_port = 78;
}

static void publishFromNormalLine(tunnel_t *source, line_t *l)
{
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(source), lineGetWID(l));
    sendPacket(source->next, packet);
    twfRequire(packet_count == 0 && lineRunnableEventCount(packet) == 1 && twfLineRefCount(packet) == 2,
               "an idle packet line interrupted the normal callback or lost its reference");
}

static void queuePacketInputs(tunnel_t *source, line_t *packet, sbuf_t *buf)
{
    /* The source remains active. Replies generated by the transform
     * itself would be canceled when it bypasses its packet slot. */
    tunnelNextUpstreamPayload(source, packet, buf);
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'y'));
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'z'));
    tunnelUpstreamPayload(source->next->next, packet, payload(packet, 'h'));
}

static void bypassWithWaitingOutput(tunnel_t *t, line_t *packet, sbuf_t *buf)
{
    tunnelBypassLine(t, packet);
    tunnelNextUpstreamPayload(t, packet, buf);
    twfRequire(events.len == 0, "a queued packet header interrupted the forwarding callback");
}

static void queueBeforePacketBypass(tunnel_t *source, line_t *normal)
{
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(source), lineGetWID(normal));
    /* The normal queue empties first. When the source forwards z, the
     * bypass has already redirected y from the relay to the same sink. */
    tunnelDownstreamResume(source, normal);
    tunnelUpstreamPayload(source, packet, payload(packet, 'z'));
    tunnelNextUpstreamPayload(source, packet, payload(packet, 'y'));
}

static void casePacketOrder(tunnel_t *source, tunnel_t *relay, tunnel_t *sink, line_t *packet)
{
    twfSetCase("a normal-to-packet handoff queues a snapshot even on an idle packet line");
    line_t *normal = lineCreateForTunnel(source, 0);
    lineRef(normal);
    source->fnPauseD = publishFromNormalLine;
    sink->fnPayloadU = packetReply;
    tunnelDownstreamPause(source, normal);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1 &&
                   strcmp(packet->routing_context.dest_ctx.domain, "changed.test") == 0,
               "packet handoff changed the source's later context");
    tunnelCloseFrom(source, normal);
    twfRequireOwnedLineReclaimed(normal, "normal source of a packet");
    packet_count     = 0;
    source->fnPauseD = countPause;

    twfSetCase("pending packet input stays behind the bypassed transform's output");
    events             = (twf_trace_t) {0};
    source->fnPayloadD = queuePacketInputs;
    relay->fnPayloadU  = bypassWithWaitingOutput;
    sink->fnPayloadU   = respond;
    tunnelDownstreamPayload(source, packet, payload(packet, 'x'));
    twfRequireEqualText(events.seq, "hxyz", "packet bypass reordered pending inputs behind the forwarded body");
    twfRequire(lineRunnableEventCount(packet) == 0 && twfLineRefCount(packet) == 1,
               "packet handoff retained a delivery");
    source->fnPayloadD = packetReply;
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
    twfSetCase("packet snapshots, persistent lifetime and pending work at quiescence");
    sink->fnPayloadU = queuePacketBurst;
    sink->onLineCleanup = cleanupDuringPacketBurst;
    other_line       = lineCreateForTunnel(sink, 0);
    lineRef(other_line);
    pause_count = 0;
    sendPacket(sink, packet);
    twfRequire(lineRunnableEventCount(packet) == kBurstPauses + 3 - (kTunnelDispatchQuantum - 1) &&
                   twfLineRefCount(packet) == 2,
               "pending packet events must share one reference in addition to the chain's reference");
    for (unsigned i = 0; i <= kBurstPauses / kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake);
         ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequire(pause_count == kBurstPauses && packet_count == 1 && packet_finishes == 2 && twfLineRefCount(packet) == 1,
               "large packet queue dropped data, coalesced Finish or retained references");
    twfRequire(packet_cleanups == 1 && ! lineIsAlive(other_line), "lost or repeated companion cleanup");
    twfRequireOwnedLineReclaimed(other_line, "queued cleanup behind packet burst");
    other_line       = NULL;
    packet_count     = 0;
    sink->fnPayloadU = yieldAfterBatch;
    sendPacket(sink, packet);
    twfRequire(packet_count == 0 && twfLineRefCount(packet) == 2, "reply did not wait for the next turn");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1 &&
                   strcmp(packet->routing_context.dest_ctx.domain, "changed.test") == 0 &&
                   packet->routing_context.peer_source_port == 78,
               "packet delivery clobbered the current route");
    twfSetCase("a packet bypass preserves sink order after a different line drains");
    relay->fnPayloadU = yieldAfterBatch;
    sendPacket(relay, packet);
    twfRequire(lineRunnableEventCount(packet) == 1, "expected a generated reply waiting for delivery");
    events            = (twf_trace_t) {0};
    line_t *normal    = twfObservedLine(source);
    source->fnPauseD  = queueBeforePacketBypass;
    source->fnResumeD = resumeDown;
    sink->fnPayloadU  = respond;
    tunnelDownstreamPause(source, normal);
    twfRequire(lineRunnableEventCount(normal) == 1 && lineRunnableEventCount(packet) == 3,
               "expected a queued Resume and two upstream packets behind the reply");
    tunnelBypassLine(relay, packet);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "ryz", "a fresh packet forward overtook the bypassed relay's queued input");
    twfRequire(! tunnelIsEnabledForLine(relay, packet) && packet_count == 1 && twfLineRefCount(packet) == 1,
               "bypassing a packet transform leaked or delivered its stale reply");
    tunnelCloseFrom(source, normal);
    twfReleaseObservedLine(normal);

    twfSetCase("pending work at quiescence");
    source->fnPauseD = countPause;
    sink->fnPayloadU = yieldAfterBatch;
    sendPacket(sink, packet);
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
    line_t *late   = prepareSelectedGate();
    line_t *queued = grantBeforeDrain();
    tunnel_feedback_wait_t waiting = {0};
    admission_trace_t grant   = {0};
    line_t           *parked  = parkBeforeDrain(&waiting, &grant);
    startDropCapture(env);
    line_t *closing = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], closing);
    tunnelBlockUpstreamPayload(path[kC], closing);
    tunnelNextUpstreamPayload(path[kB], closing, payload(closing, 'x'));
    closeHere(path[kA], closing);
    twfRequire(closing->close_item, "a parked close has no deadline to expire");
    wloopInvokeControlCallback(env->loop, registerShutdownDecisions, packet);
    tunnelDispatchQuiesce(&env->worker);
    twfRequire(! tunnelFeedbackPending(&waiting) && ! tunnelFeedbackPending(&boundary.inherited) &&
                   ! tunnelFeedbackPending(&boundary.reads) && ! tunnelFeedbackPending(&boundary.independent) &&
                   ! tunnelContinue(outer_line, &boundary.inherited, rejectDecision, NULL),
               "quiescence retained or readmitted a feedback decision");
    closeHere(path[kA], outer_line);
    twfRequire(outer_line->aborting && lineRunnableEventCount(packet) == 1 && lineRunnableEventCount(other_line) == 1,
               "local close ran unrelated queue cleanup before worker drain");
    events = (twf_trace_t) {0};
    tunnelDispatchDrain(&env->worker);
    branchAfterDrain(branch_line, active_branch);
    twfRequire(admission.marker && ! admission.commits && ! admission.entries && admission.settlements == 1,
               "Stop committed or leaked a queued grant");
    checkDeath(queued);
    twfRequire(! grant.commits && ! grant.delivered && grant.settlements == 1, "Stop lost a parked delivery");
    checkDeath(parked);
    twfRequire(! drop_lines, "shutdown reported a close it expired itself");
    checkDeath(closing);
    networkloggerDestroy();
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
        t->fnInitU    = initUp;
        t->fnFinishU  = finishUp;
        t->fnFinishD  = finishDown;
        t->fnPayloadD = payloadDown;
    }
    path[kA]->fnEstD     = estDown;
    path[kE]->fnResumeU  = resumeDown;
    path[kA]->fnPauseD   = recordPause;
    path[kA]->fnResumeD  = resumeDown;
    path[kB]->fnPayloadU = observeUp;
    path[kE]->fnPayloadU = respond;
    // The A -> B -> C -> D -> E path visits slots in both index directions.
    tunnel_t       *nodes[] = {path[kD], path[kA], path[kE], path[kB], path[kC]};
    tunnel_chain_t *chain   = twfChainCreate(nodes, ARRAY_SIZE(nodes), false);
    caseFifo();
    caseSelfReplay(&env);
    caseBusyAncestor(&env);
    caseBusyLifecycle();
    caseDirectionalRoutes(IP_PROTO_UDP);
    caseDirectionalRoutes(IP_PROTO_TCP);
    caseReceiverOrder();
    caseTransparentReplay(&env);
    caseCrossLine();
    caseCloseFromForeignFrame();
    caseNestedTransition();
    caseIndependentCleanup();
    caseHeaderBeforeBody(&env);
    caseNestedOutput(&env, kNestedPayload, false);
    caseNestedOutput(&env, kNestedResume, false);
    caseNestedOutput(&env, kNestedPayload, true);
    caseNestedOutput(&env, kNestedResume, true);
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
    caseCapacityHandoff(&env);
    caseDescriptorCopy();
    caseDiscardClosesSource();
    caseDirectionalLimits(&env);
    caseTransfers();
    caseProducerWatermarks(&env);
    caseLinkedProducer(&env);
    caseOutputSealed();
    caseClosingClock(&env);
    caseDeferredFinish(&env);
    caseDrainPeerLoss(&env);
    casePendingInitCompletion(&env);
    caseFinishObservation(&env);
    caseParkedTransition(&env);
    caseFailedFinish(&env);
    caseCompetingCloses(&env);
    caseCleanupAfterOverflow(&env);
    caseDropReport(&env);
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
    caseCallbackQuanta(&env);
    caseSustainedArrivals(&env);
    caseDetachedClose(&env);
    caseFeedbackAcrossClose(&env, kCloseDuringFifo);
    caseFeedbackAcrossClose(&env, kCloseDuringFeedback);
    caseFeedbackAcrossClose(&env, kFeedbackOnly);
    caseDecisionAfterByteLimit(&env);
    caseSocketAndFifo(&env);
    caseDirectRouteExit(&env);
    caseDatagramRoute(&env);
    caseLargeBacklog(&env);
    caseTransparentAndReuse(env.loop);
    caseBranchRoutes(&env);
    casePacketAndStop(&env);
    twfChainDestroy(chain);
    for (unsigned i = 0; i < kCount; ++i)
        tunnelDestroy(path[i]);
    twfWorkerEnvTeardown(&env);
    return 0;
}
