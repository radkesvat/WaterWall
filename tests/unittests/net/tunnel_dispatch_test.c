/*
 * Covers: managed normal lines on one event worker, including upstream Init, downstream Est
 * and reversals of Pause, Resume, Payload and Finish. A -> B -> C -> D -> E uses indexed slots
 * and line pools. Calls to another line in either direction wait until the
 * current traversal returns. A nested self-call shares its outer slot.
 * Also exercises transparent forwarding, protected cleanup, queue limits, yield,
 * packet route snapshots and drain.
 * Checks: brackets mark an active frame, lowercase letters record events
 * at their destinations, and capital letters identify recipients of Finish.
 * CTest: waterwall.tunnel_dispatch_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "tunnel_dispatch.h"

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

static void cleanup(tunnel_t *t, line_t *l)
{
    twfRequire(lineIsAlive(l) && lineTunnelIsAttached(l, t) && *(uint8_t *) lineGetState(l, t) == 1,
               "cleanup without a live local slot");
    twfRequire(! lineCanStartWork(l, t), "protocol admission remained open during cleanup");
    lineZeroState(lineGetState(l, t), t->lstate_size);
}

static void closeHere(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l, cleanup);
}

static void makeTransparent(tunnel_t *t, line_t *l)
{
    tunnelMakeTransparent(t, l, cleanup);
}

static void checkTransparent(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t) && tunnelIsTransparentForLine(t, l) && ! lineCanStartWork(l, t),
               "transparent forwarding lost its slot or retained protocol admission");
    twfRequireLineStateZeroed(l, t, "transparent relay retained protocol state");
}

static void checkProtectedState(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t) && tunnelIsActiveForLine(t, l) && *(uint8_t *) lineGetState(l, t) == 1,
               "the caller's slot was destroyed before its callback returned");
}

static line_t *createLine(tunnel_t *owner)
{
    line_t *l = lineCreateForTunnel(owner, 0);
    twfRequire(lineCanStartWork(l, owner), "creator cannot start work on a reused line");
    lineRef(l); // Observe logical death independently of the creator reference.
    for (unsigned i = 0; i < kCount; ++i)
    {
        twfRequire(tunnelIsActiveForLine(path[i], l), "pooled line retained a disabled protocol");
        twfRequire(lineTunnelIsAttached(l, path[i]) == (path[i] == owner), "unexpected participant before Init");
    }
    attach(owner, l);
    return l;
}

static void checkDeath(line_t *l)
{
    twfRequire(! lineIsAlive(l) && linePendingDispatchCount(l) == 0, "line or queued work survived terminal delivery");
    for (unsigned i = 0; i < kCount; ++i)
    {
        twfRequire(! lineTunnelIsAttached(l, path[i]), "participant survived close");
        twfRequire(! tunnelIsTransparentForLine(path[i], l), "transparent forwarding survived close");
        twfRequireLineStateZeroed(l, path[i], "close left a local slot behind");
    }
    generic_pool_t *pool   = l->pools[0];
    size_t          in_use = genericpoolGetInUse(pool);
    twfRequireOwnedLineReclaimed(l, "managed close");
    twfRequire(genericpoolGetInUse(pool) + 1 == in_use, "pool did not reclaim exactly one observed line");
    twfRequireNoLeakedBuffers();
}

static void initUp(tunnel_t *t, line_t *l)
{
    attach(t, l);
    if (t->next != NULL)
        tunnelNextUpStreamInit(t, l);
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
    cleanup(t, l);
    for (unsigned i = 0; i < kCount; ++i)
        if (path[i] == t)
            twfRecord(&events, (char) ('A' + i));
}

static void finishUp(tunnel_t *t, line_t *l)
{
    twfRequire(t != l->dispatch_owner, "creator received upstream Finish");
    recordFinish(t, l);
    if (t->next != NULL)
        tunnelNextUpStreamFinish(t, l);
}

static void finishDown(tunnel_t *t, line_t *l)
{
    twfRequire(! l->aborting || t == l->dispatch_owner, "forced cleanup sent downstream Finish to a borrower");
    recordFinish(t, l);
    if (t != l->dispatch_owner)
        tunnelPrevDownStreamFinish(t, l);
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
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }
    if (consume(l, buf) == 'a')
    {
        tunnelNextUpStreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, path[kB]) && linePendingDispatchCount(other_line) == 1,
                   "the idle companion's upstream Init interrupted the downstream payload");
        tunnelNextUpStreamPayload(t, l, payload(l, 'x'));
    }
}

static void observeUp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelNextUpStreamPayload(t, l, buf);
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

    tunnelPrevDownStreamEst(t, l);
    tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamPayload(t, l, payload(l, 'a'));
    tunnelPrevDownStreamResume(t, l);
    tunnelPrevDownStreamPayload(t, l, payload(l, 'b'));
}

static void caseFifo(void)
{
    twfSetCase("an idle companion waits in the worker FIFO alongside same-line reversals");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    other_line        = createLine(path[kA]);
    path[kE]->fnInitU = recordOtherInit;
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'q'));
    // The new line's Init and the response on the original both wait behind Resume and b.
    twfRequireEqualText(events.seq, "[q]eparbi[x]", "wrong companion Init or same-line reversal order");
    path[kE]->fnInitU = initUp;
    closeHere(path[kE], other_line);
    checkDeath(other_line);
    other_line = NULL;
    twfRequire(lineCanStartWork(l, path[kA]), "closing a separate line closed the original");
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[q]eparbi[x]DCBABCDE", "Finish reflected or skipped a live participant");
    checkDeath(l);
}

static bool request_close;
static bool replay_pause;

static void recordCleanup(tunnel_t *t, line_t *l)
{
    cleanup(t, l);
    twfRecord(&events, 'k');
}

static void unexpectedCleanup(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(false, "cleanup ran twice or the lower-priority request won");
}

static void retireB(tunnel_t *t, line_t *line)
{
    if (request_close)
    {
        tunnelMakeTransparent(t, line, unexpectedCleanup);
        tunnelCloseFrom(t, line, recordCleanup);
        tunnelMakeTransparent(t, line, unexpectedCleanup);
        tunnelCloseFrom(t, line, unexpectedCleanup);
    }
    else
    {
        tunnelMakeTransparent(t, line, recordCleanup);
        tunnelMakeTransparent(t, line, unexpectedCleanup);
    }
    checkProtectedState(t, line);
    twfRequire(! lineCanStartWork(line, t), "pending cleanup admitted independent work");
}

static void retireFromCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(l == other_line && outer_line->dispatch_depth == 0, "companion entered the original traversal");
    twfRecord(&events, 'b');
    retireB(t, outer_line);
    twfRequire(linePendingDispatchCount(outer_line) == 1 && lineCanStartWork(l, t),
               "repeated requests did not share one cleanup or disabled the companion");
}

static void signalCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(l == outer_line, "Pause reached the wrong C");
    tunnelNextUpStreamPause(t, other_line);
    tunnelPrevDownStreamPause(t, other_line);
    twfRequire(linePendingDispatchCount(other_line) == 2, "one direction entered the idle companion");
}

static void replayBeforeSending(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    if (replay_pause)
        tunnelUpStreamPause(t, l);
    else
        tunnelNextUpStreamPause(t, l);
    checkProtectedState(t, l);
    twfRequire(lineCanStartWork(l, t) == (other_line != NULL), "admission changed at the wrong callback boundary");
    tunnelNextUpStreamPayload(t, l, buf);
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
    path[kD]->fnPauseU   = recordPause;
    for (unsigned i = 0; i < 4; ++i)
    {
        events        = (twf_trace_t) {0};
        request_close = (i & 1) != 0;
        replay_pause  = (i & 2) != 0;
        outer_line    = createLine(path[kA]);
        other_line    = createLine(path[kA]);
        tunnelNextUpStreamInit(path[kA], outer_line);
        tunnelNextUpStreamInit(path[kA], other_line);
        tunnelNextUpStreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequireEqualText(
            events.seq, request_close ? "[x]pbkCDEA" : "[x]pbk", "companion ran early, dropped x or repeated cleanup");
        checkRetiredB();
        closeHere(path[kA], other_line);
        checkDeath(other_line);
        other_line = NULL;
    }
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnPauseD   = tunnelDefaultDownStreamPause;
    path[kC]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kD]->fnPauseU   = tunnelDefaultUpStreamPause;
}

static void nestedRetirement(tunnel_t *t, line_t *l)
{
    twfRequire(l == outer_line && l->dispatch_depth >= 2, "self-directed Pause did not run inside Payload");
    retireB(t, l);
}

static void caseNestedTransition(void)
{
    twfSetCase("nested close or transparency waits for the outermost callback using the slot");
    path[kB]->fnPayloadU = replayBeforeSending;
    path[kB]->fnPauseU   = nestedRetirement;
    replay_pause         = true;
    for (unsigned i = 0; i < 2; ++i)
    {
        events        = (twf_trace_t) {0};
        request_close = i != 0;
        outer_line    = createLine(path[kA]);
        tunnelNextUpStreamInit(path[kA], outer_line);
        tunnelNextUpStreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        twfRequireEqualText(events.seq, request_close ? "[x]kCDEA" : "[x]k", "cleanup interrupted B's outer handler");
        checkRetiredB();
    }
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnPauseU   = tunnelDefaultUpStreamPause;
}

static bool close_during_cleanup;

static void replyDuringCleanup(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    if (! close_during_cleanup)
        tunnelPrevDownStreamPayload(t, outer_line, payload(outer_line, 'x'));
}

static void cleanupWithCompanion(tunnel_t *t, line_t *l)
{
    twfRequire(! lineCanStartWork(l, t), "cleanup admitted independent work before calling out");
    twfRecord(&events, '[');
    tunnelUpStreamInit(t, other_line);
    if (close_during_cleanup)
        tunnelCloseFrom(t, l, unexpectedCleanup);
    checkProtectedState(t, l);
    twfRequire(! lineTunnelIsAttached(other_line, t) && linePendingDispatchCount(other_line) == 1,
               "a companion interrupted independent cleanup");
    cleanup(t, l);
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
        tunnelNextUpStreamInit(path[kA], outer_line);
        path[kC]->fnInitU    = replyDuringCleanup;
        close_during_cleanup = close_requested != 0;
        tunnelMakeTransparent(path[kB], outer_line, cleanupWithCompanion);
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
    tunnelNextUpStreamPayload(t, l, buf);
    tunnelPrevDownStreamPayload(t, l, payload(l, 'h'));
}

static void observeDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelPrevDownStreamPayload(t, l, buf);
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
    tunnelNextUpStreamPayload(t, l, buf);
    // The other line must wait. Its reverse reply joins the FIFO after the headers.
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'o'));
    tunnelPrevDownStreamPayload(t, l, payload(l, 'h'));
    tunnelPrevDownStreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownStreamResume(t, l);
}

static void interleavedReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l == other_line)
        tunnelDownStreamPayload(path[kB], l, buf);
    else
        tunnelPrevDownStreamPayload(t, l, buf);
}

static void sendThreeHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sendHeader(t, l, buf);
    tunnelPrevDownStreamPayload(t, l, payload(l, 'i'));
    tunnelPrevDownStreamPayload(t, l, payload(l, 'j'));
}

static void sendFromCompanion(tunnel_t *t, line_t *l)
{
    attach(t, l);
    // The association selects the same resolved entry for every byte.
    tunnel_t *entry = path[kB];
    tunnelDownStreamPayload(entry, outer_line, payload(outer_line, 'h'));
    tunnelDownStreamPayload(entry, outer_line, payload(outer_line, 'i'));
    tunnelDownStreamPayload(entry, outer_line, payload(outer_line, 'j'));
}

static void startOtherOnPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    tunnelNextUpStreamInit(t, other_line);
}

static void transitionAfterForward(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpStreamPayload(t, l, buf);
    makeTransparent(t, l);
}

static void sendManyHeaders(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelNextUpStreamPayload(t, l, buf);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPayload(t, l, payload(l, 'h'));
}

static void sendHeaderAtTurnLimit(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    /* B receives x on the last event of this turn. Its forward returns
     * with both h and x queued before A can start the companion. */
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamResume(t, l);
    sendHeader(t, l, buf);
}

static bool companion_started;

static void startOnHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (consume(l, buf) == 'h' && ! companion_started)
    {
        companion_started = true;
        tunnelNextUpStreamInit(t, other_line);
        twfRequire(! lineTunnelIsAttached(other_line, t->next), "the header was interrupted by a companion Init");
    }
}

static void sendLaterPayload(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    tunnelPrevDownStreamPayload(t, outer_line, payload(outer_line, 'y'));
}

static void sendLaterResume(tunnel_t *t, line_t *l)
{
    recordOtherInit(t, l);
    tunnelPrevDownStreamResume(t, outer_line);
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
    tunnelPrevDownStreamPayload(t, l, payload(l, 'j'));
}

static void replyWithPause(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    lineReuseBuffer(l, buf);
    tunnelPrevDownStreamPause(t, l);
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
    tunnelNextUpStreamInit(path[kA], outer_line);
    other_line           = createLine(path[kA]);
    path[kA]->fnPayloadD = startOnHeader;
    path[kB]->fnInitU    = signals ? sendLaterResume : sendLaterPayload;
    path[kB]->fnPayloadU = across_yield ? sendManyHeaders : sendHeader;
    path[kB]->fnPayloadD = observeDown;
    path[kC]->fnPayloadU = signals ? replyWithPause : tunnelPrevDownStreamPayload;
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
    tunnelNextUpStreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
    unsigned offset = 0;
    if (across_yield)
    {
        const bool at_limit = output == kNestedTransparency;
        twfRequire(wloopDeferPending(&env->worker.dispatch.wake) && linePendingDispatchCount(outer_line) == 2 &&
                       linePendingDispatchCount(other_line) == (at_limit ? 0u : 1u) &&
                       lineCanStartWork(outer_line, path[kB]),
                   "the final header and forward must both wait across the yield");
        twfRequire(twfLineRefCount(outer_line) == 4 && env->worker.dispatch.budget.used.bytes == (signals ? 1u : 2u),
                   "a waiting send lost its queue reference or byte charge");
        offset = events.len;
        discard wloopProcessEvents(env->loop, 0);
    }
    if (output == kNestedTransparency)
    {
        checkTransparent(path[kB], outer_line);
        twfRequire(lineCanStartWork(outer_line, path[kA]) && lineCanStartWork(outer_line, path[kC]),
                   "B's transition disconnected A or C");
        tunnelPrevDownStreamPayload(path[kC], outer_line, payload(outer_line, 'y'));
    }
    const char *expected = signals ? "hpir" : across_yield ? "hxiy" : "[]hxiy";
    if (output == kNestedClose)
        expected = across_yield ? "hxiyCDEA" : "[]hjxiyCDEA";
    twfRequireEqualText(events.seq + offset, expected, "companion work passed a header, forward or Finish");
    twfRequire(linePendingDispatchCount(outer_line) == 0 && env->worker.dispatch.budget.used.charge == 0,
               "ordered delivery left a pending event or charged buffer");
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
    path[kC]->fnPayloadU    = tunnelDefaultUpStreamPayload;
}

static void expandBody(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sbufAppendBytesInPlace(buf, "!", 1);
    tunnelPrevDownStreamPayload(t, l, buf);
}

static void caseBacklogLimit(twf_worker_env_t *env)
{
    twfSetCase("a waiting body shares the queue budget with its earlier header");
    /* A one-byte reply and one-byte header fit. Once B expands the reply,
     * queueing it behind the header must trigger ordinary stream refusal. */
    buffer_budget_t           *budget = &env->worker.dispatch.budget;
    const buffer_budget_cost_t saved  = bufferbudgetGetLimits(budget);
    bufferbudgetAssertEmpty(budget);
    bufferbudgetInit(budget, (buffer_budget_cost_t) {.bytes = 2, .charge = kTunnelDispatchChargeLimit});
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadU = sendHeader;
    path[kB]->fnPayloadD = expandBody;
    path[kC]->fnPayloadU = tunnelPrevDownStreamPayload;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'x'));
    twfRequireEqualText(events.seq, "BCDEA", "refused body or stale header escaped cleanup");
    checkDeath(l);
    twfRequire(budget->used.bytes == 0 && budget->used.charge == 0, "refusal leaked worker credit");
    bufferbudgetInit(budget, saved);
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static void caseHeaderBeforeBody(twf_worker_env_t *env)
{
    twfSetCase("a direct forward and Finish must not pass an earlier header to the same neighbor");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendHeader;
    path[kD]->fnPayloadU = tunnelPrevDownStreamPayload;
    path[kC]->fnPayloadD = sendBodyAndClose;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hdDEBA", "header, body and Finish arrived out of order");
    checkDeath(l);

    twfSetCase("a waiting forward joins the worker FIFO behind queued signals and interleaved work");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendInterleavedHeaders;
    path[kD]->fnPayloadU = interleavedReply;
    other_line           = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], other_line);
    l = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hirdDEBAo", "an unrelated line ran inside the current traversal");
    checkDeath(l);
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    other_line           = NULL;
    path[kD]->fnPayloadU = tunnelPrevDownStreamPayload;

    twfSetCase("queued headers keep their order through a transparent relay");
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadU = transitionAfterForward;
    path[kC]->fnPayloadU = sendThreeHeaders;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[]hijdDEA", "transition changed the order of pending submissions");
    checkDeath(l);

    twfSetCase("a companion can target the same selected relay throughout a transition");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = startOtherOnPayload;
    outer_line           = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], outer_line);
    other_line        = createLine(path[kC]);
    path[kD]->fnInitU = sendFromCompanion;
    tunnelNextUpStreamPayload(path[kA], outer_line, payload(outer_line, 'q'));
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
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hijdDEA", "the transition lost the body's place in the queue");
    checkDeath(l);

    twfSetCase("an older header closes the receiver during a body send");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendHeader;
    path[kB]->fnPayloadD = closeOnHeader;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[][]hADE", "the body reached a retired receiver or stranded a participant");
    checkDeath(l);

    path[kB]->fnPayloadD = payloadDown;

    twfSetCase("queued headers share the worker quantum and Finish follows the suffix");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendManyHeaders;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequire(lineIsAlive(l) && ! lineTunnelIsAttached(l, path[kC]) && wloopDeferPending(&env->worker.dispatch.wake) &&
                   linePendingDispatchCount(l) == 4,
               "FIFO skipped the quantum or lost a terminal obligation");
    twfRequire(events.len == kTunnelDispatchQuantum + 3 && memcmp(events.seq, "[][]", 4) == 0,
               "wrong number of headers waited for the forwarding callback to return");
    for (unsigned i = 4; i < events.len; ++i)
        twfRequire(events.seq[i] == 'h', "a body or Finish passed the pending headers");
    const unsigned delivered = events.len;
    discard        wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq + delivered, "hdDEBA", "yield reordered the final header, body or Finish");
    checkDeath(l);

    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static void queueUpstreamHeader(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownStreamPayload(t, l, buf);
    tunnelNextUpStreamPayload(t, l, payload(l, 'h'));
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
    path[kB]->fnPayloadD = tunnelNextUpStreamPayload;
    path[kC]->fnPayloadU = closeWithoutBody;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelPrevDownStreamPayload(path[kE], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "dhDEBA", "upstream Finish passed the pending header");
    checkDeath(l);
    path[kC]->fnPayloadD = payloadDown;
    path[kB]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;

    twfSetCase("an independent closer notifies its own neighbor before the earlier Finish arrives");
    events               = (twf_trace_t) {0};
    path[kB]->fnPayloadD = closeOnHeader;
    path[kC]->fnPayloadU = sendHeader;
    path[kC]->fnPayloadD = closeWithoutBody;
    path[kD]->fnPayloadU = tunnelPrevDownStreamPayload;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'd'));
    twfRequireEqualText(events.seq, "[]dhADE", "downstream Finish lost its inline turn after an independent loss");
    checkDeath(l);
    path[kB]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kC]->fnPayloadD = payloadDown;
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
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

static void forwardAfterPauses(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelPrevDownStreamPause(t, l);
    tunnelNextUpStreamPayload(t, l, buf);
}

static void queueHeaderDown(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    forwardAfterPauses(t, l, buf);
    tunnelPrevDownStreamPayload(t, l, payload(l, 'h'));
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
}

static void queueHeaderUp(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelNextUpStreamPause(t, l);
    queueUpstreamHeader(t, l, buf);
    if (reply_path != kSingleRelay)
        makeTransparent(t, l);
}

static void sendReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const bool               upstream     = t == path[kA];
    TunnelFlowRoutinePayload send_payload = upstream ? tunnelNextUpStreamPayload : tunnelPrevDownStreamPayload;
    send_payload(t, l, buf);
    if (reply_path != kSingleRelay)
    {
        // The first byte is a handshake. Only the negative control skips a hop for i.
        send_payload(t, l, payload(l, 'x'));
        if (reply_path != kMixedTargets)
            send_payload(t, l, payload(l, 'i'));
        else if (upstream)
            tunnelUpStreamPayload(path[kC], l, payload(l, 'i'));
        else
            tunnelDownStreamPayload(path[kB], l, payload(l, 'i'));
    }
    if (reply_path != kSingleRelay || ! finish_reply)
        send_payload(t, l, payload(l, 'y'));
    if (finish_reply)
        closeHere(t, l);
}

static void transitionAfterReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownStreamPayload(t, l, buf);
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
    tunnelPrevDownStreamPayload(t, l, buf);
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
                pause_count        = 0;
                line_t *l          = createLine(path[kA]);
                tunnelNextUpStreamInit(path[kA], l);
                sbuf_t *request = payload(l, single ? 'x' : 'q');
                if (upstream)
                    tunnelPrevDownStreamPayload(end, l, request);
                else
                    tunnelNextUpStreamPayload(path[kA], l, request);
                twfRequire(pause_count == preliminary_pauses, "lost a preliminary signal");
                if (preliminary_pauses != 0)
                {
                    twfRequire(wloopDeferPending(&env->worker.dispatch.wake), "expected a yield during the reply");
                    if (single && preliminary_pauses == kTunnelDispatchQuantum - 1)
                    {
                        checkTransparent(path[kB], l);
                        twfRequire(linePendingDispatchCount(l) == 3 && twfLineRefCount(l) == 5,
                                   "header, body and remaining input must retain their queue references");
                    }
                    discard wloopProcessEvents(env->loop, 0);
                }
                const char *expected = finish_reply ? (upstream ? cases[i].up : cases[i].down) : cases[i].open;
                twfRequireEqualText(events.seq, expected, "relay changed the receiver's submission order");
                twfRequire(linePendingDispatchCount(l) == 0, "transition stranded a delivery");
                if (! finish_reply)
                {
                    checkTransparent(path[kB], l);
                    if (! single)
                        checkTransparent(path[kC], l);
                    closeHere(path[kA], l);
                }
                checkDeath(l);
                bufferbudgetAssertEmpty(&env->worker.dispatch.budget);
            }
        }
        end->fnInitU          = initUp;
        end->fnPauseU         = tunnelDefaultUpStreamPause;
        end->fnPayloadU       = tunnelDefaultUpStreamPayload;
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
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'x'));
    twfRequire(linePendingDispatchCount(l) == 2, "reply and Finish must wait for the next turn");
    tunnelPrevDownStreamPayload(path[kB], l, payload(l, 'h'));
    makeTransparent(path[kB], l);
    checkTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "hxA", "independent transition lost the header");
    checkDeath(l);

    twfSetCase("Finish cannot pass a queued header without a yield");
    events               = (twf_trace_t) {0};
    preliminary_pauses   = 0;
    reply_path           = kHandshake;
    path[kB]->fnPayloadU = queueHeaderDown;
    path[kC]->fnPayloadU = finishWithoutReply;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'q'));
    twfRequireEqualText(events.seq, "hA", "Finish skipped the header when the relay became transparent");
    checkDeath(l);

    twfSetCase("the last handshake byte and a pending Finish cross consecutive transitions");
    events               = (twf_trace_t) {0};
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelNextUpStreamPayload;
    path[kC]->fnPayloadD = consumeHandshake;
    path[kD]->fnInitU    = attach;
    path[kD]->fnPayloadU = replyThenFinish;
    l                    = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'q'));
    twfRequireEqualText(events.seq, "hA", "a second transition lost the pending header");
    checkDeath(l);
    bufferbudgetAssertEmpty(&env->worker.dispatch.budget);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kD]->fnInitU    = initUp;
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static void holdInitAtB(tunnel_t *t, line_t *l)
{
    attach(t, l);
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamResume(t, l);
}

/* B is waiting to start C. Leave one downstream Resume pending across a
 * real worker yield so even a new upstream traversal must join the FIFO. */
static line_t *createBackloggedLine(twf_worker_env_t *env)
{
    pause_count        = 0;
    path[kA]->fnPauseD = countPause;
    path[kB]->fnInitU  = holdInitAtB;
    line_t *l          = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    twfRequire(pause_count == kTunnelDispatchQuantum && linePendingDispatchCount(l) == 1 &&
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
    tunnelNextUpStreamInit(t, other_line);
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'x'));
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'y'));
    twfRecord(&events, ']');
}

static void transitionOnInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    tunnelNextUpStreamInit(t, l);
    makeTransparent(t, l);
}

static void caseTransparentWhileForwarding(twf_worker_env_t *env, bool during_init)
{
    twfSetCase(during_init ? "queued bytes cannot overtake the Init that makes a relay transparent"
                           : "queued bytes cannot overtake the payload that makes a relay transparent");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    other_line           = createBackloggedLine(env);
    path[kB]->fnPayloadU = queueStartAndData;
    path[kC]->fnInitU    = during_init ? transitionOnInit : initUp;
    path[kC]->fnPayloadU = transitionAfterForward;
    path[kE]->fnInitU    = recordOtherInit;
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'q'));
    twfRequire(! lineTunnelIsAttached(other_line, path[kC]) && linePendingDispatchCount(other_line) == 4,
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
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kE]->fnInitU    = initUp;
}

static void reverseThenForward(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownStreamPause(t, l);
    tunnelNextUpStreamPayload(t, l, buf);
    tunnelPrevDownStreamResume(t, l);
}

static void reverseThenInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    tunnelPrevDownStreamPause(t, l);
    tunnelNextUpStreamInit(t, l);
    twfRequire(lineTunnelIsAttached(l, path[kE]), "the first reversal deferred later upstream Init");
    closeHere(t, l);
}

static void caseReverseThenForward(void)
{
    twfSetCase("defer only the opposite direction in a mixed callback");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = reverseThenForward;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'u'));
    twfRequireEqualText(events.seq, "[u]pr", "a reverse Pause delayed synchronous upstream output");
    closeHere(path[kA], l);
    checkDeath(l);
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;

    twfSetCase("upstream Init after a reverse Pause must run before local close");
    events            = (twf_trace_t) {0};
    path[kB]->fnInitU = reverseThenInit;
    l                 = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "CDEpA", "late Init, lost pressure or missing Finish");
    checkDeath(l);
    path[kB]->fnInitU = initUp;
}

static void observeInit(tunnel_t *t, line_t *l)
{
    attach(t, l);
    twfRecord(&events, '[');
    tunnelNextUpStreamInit(t, l);
    twfRequire(lineCanStartWork(l, t) && ! lineCanStartWork(l, t->next), "Init refusal retired its waiting caller");
    twfRequire(lineTunnelIsAttached(l, t) && ! lineTunnelIsAttached(l, t->next), "wrong pending Finish recipient");
    // Deliberately retry on this same line while the first rejection's Finish is queued.
    tunnelNextUpStreamInit(t, l);
    twfRequire(! lineTunnelIsAttached(l, t->next) && linePendingDispatchCount(l) == 1,
               "retrying Init reopened a retired slot or started a second close");
    twfRecord(&events, ']');
}

static void caseMiddleCreator(void)
{
    twfSetCase("close outside a callback finishes upstream before returning to an internal creator");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kB]);
    tunnelNextUpStreamInit(path[kB], l);
    closeHere(path[kC], l);
    twfRequireEqualText(events.seq, "DEB", "Finish ran out of order or crossed the creator");
    checkDeath(l);
}

static void startWriteAndRetire(tunnel_t *t, line_t *l)
{
    twfRecord(&events, '[');
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelNextUpStreamPause(t, l);
    tunnelNextUpStreamInit(t, other_line);
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'x'));
    retireB(t, other_line);
    twfRequire(linePendingDispatchCount(other_line) == 3 && ! lineTunnelIsAttached(other_line, t->next),
               "queued cleanup ran before its Init or created multiple FIFO positions");
    const unsigned before = twfRecycleCount();
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, '!'));
    twfRequire(twfRecycleCount() == before + 1 && linePendingDispatchCount(other_line) == 3,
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
    discard l;
    tunnelCloseFrom(t, other_line, unexpectedCleanup);
    twfRequire(! lineCanStartWork(other_line, t), "a queued close permitted another task");
}

static void queueHandoff(tunnel_t *t, line_t *l)
{
    discard l;
    tunnelMakeTransparent(t, other_line, recordCleanup);
}

static void submitBeforeHandoff(tunnel_t *t, line_t *l)
{
    /* The input at B or D is older than C's handoff, but the eventual
     * forward to C is newer. It must see C's forwarding defaults. */
    if (t == path[kB])
    {
        tunnelUpStreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelNextUpStreamPause(t, l);
    }
    else
    {
        tunnelDownStreamPayload(t, other_line, payload(other_line, 'x'));
        tunnelPrevDownStreamPause(t, l);
    }
}

static void caseQueuedHandoff(void)
{
    twfSetCase("a new forward cannot pass its receiver's queued cleanup");
    line_t *l = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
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
        tunnelNextUpStreamInit(path[kA], other_line);
        if (up)
            tunnelNextUpStreamPause(path[kA], l);
        else
            tunnelPrevDownStreamPause(path[kE], l);
        twfRequireEqualText(events.seq, "[]kx", "C ran its old protocol after handing off the slot");
        checkTransparent(path[kC], other_line);
        closeHere(path[kA], other_line);
        checkDeath(other_line);
    }
    closeHere(path[kA], l);
    checkDeath(l);
    other_line           = NULL;
    path[kB]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kD]->fnPauseD   = tunnelDefaultDownStreamPause;
    path[kC]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kC]->fnPauseD   = tunnelDefaultDownStreamPause;
    path[kD]->fnPayloadD = payloadDown;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kC]->fnPayloadD = payloadDown;
}

static void caseOrderedClose(twf_worker_env_t *env)
{
    twfSetCase("companion Init and output precede a coalesced close or transition");
    path[kB]->fnEstD   = startWriteAndRetire;
    path[kC]->fnPauseU = countPause;
    for (unsigned close = 0; close < 2; ++close)
    {
        request_close = close != 0;
        for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
        {
            events             = (twf_trace_t) {0};
            preliminary_pauses = turn_limits[i];
            pause_count        = 0;
            line_t *l          = createLine(path[kA]);
            tunnelNextUpStreamInit(path[kA], l);
            other_line        = createLine(path[kA]);
            path[kB]->fnInitU = attach;
            tunnelNextUpStreamInit(path[kA], other_line);
            path[kB]->fnInitU    = initUp;
            path[kC]->fnInitU    = recordOtherInit;
            path[kC]->fnPayloadU = recordChildPayload;
            tunnelPrevDownStreamEst(path[kC], l);
            twfRequire(pause_count == preliminary_pauses, "lost a signal before companion startup");
            if (preliminary_pauses)
            {
                const unsigned pending = preliminary_pauses + 3 - kTunnelDispatchQuantum;
                twfRequire(linePendingDispatchCount(other_line) == pending &&
                               twfLineRefCount(other_line) == 2 + pending &&
                               wloopDeferPending(&env->worker.dispatch.wake),
                           "yield lost a queued obligation or reference");
                if (request_close)
                    tunnelCloseFrom(path[kB], other_line, unexpectedCleanup);
                else
                    tunnelMakeTransparent(path[kB], other_line, unexpectedCleanup);
                checkProtectedState(path[kB], other_line);
                twfRequire(! lineCanStartWork(other_line, path[kB]) && linePendingDispatchCount(other_line) == pending,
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
            path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
            closeHere(path[kA], l);
            checkDeath(l);
        }
    }

    twfSetCase("earlier received Finish owns cleanup before a queued local request");
    events    = (twf_trace_t) {0};
    line_t *l = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    other_line = createBackloggedLine(env);
    closeHere(path[kA], other_line);
    path[kB]->fnEstD = requestLateCleanup;
    tunnelPrevDownStreamEst(path[kC], l);
    twfRequire(linePendingDispatchCount(other_line) == 3, "missing Resume, Finish or pending close");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "B", "a pending close interfered with an earlier Finish");
    checkDeath(other_line);
    closeHere(path[kA], l);
    checkDeath(l);
    other_line         = NULL;
    path[kB]->fnEstD   = tunnelDefaultDownStreamEst;
    path[kC]->fnPauseU = tunnelDefaultUpStreamPause;
}

static void caseDeferredPredecessor(twf_worker_env_t *env)
{
    twfSetCase("a live sender may extend its path before receiving Finish");
    events    = (twf_trace_t) {0};
    line_t *l = createBackloggedLine(env);
    tunnelNextUpStreamInit(path[kB], l);
    closeHere(path[kA], l);
    twfRequire(lineCanStartWork(l, path[kB]) && ! lineTunnelIsAttached(l, path[kC]),
               "queued Init ran early or lost its live sender");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "BCDE", "Finish failed to reach the new participants");
    checkDeath(l);

    twfSetCase("a transparent relay remains the predecessor for a queued Init");
    events = (twf_trace_t) {0};
    l      = createBackloggedLine(env);
    tunnelNextUpStreamInit(path[kB], l);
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
        if (orders[i].with_payload)
            tunnelNextUpStreamPayload(path[kA], l, payload(l, 'x'));
        if (orders[i].init_first)
            tunnelNextUpStreamInit(path[kB], l);
        closeHere(path[kA], l);
        if (! orders[i].init_first)
            tunnelNextUpStreamInit(path[kB], l);
        makeTransparent(path[kB], l);
        checkTransparent(path[kB], l);
        const unsigned queued = orders[i].with_payload ? 4 : 3;
        twfRequire(lineIsAlive(l) && linePendingDispatchCount(l) == queued && twfLineRefCount(l) == 2 + queued,
                   "last transparent relay dropped the creator or a queued reference");
        discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(events.seq, orders[i].expected, "Init crossed its predecessor's Finish");
        checkDeath(l);
    }

    twfSetCase("an uninitialized neighbor owes no Finish at the worker boundary");
    events = (twf_trace_t) {0};
    l      = createBackloggedLine(env); // A(Resume) already occupies the first position.
    for (unsigned i = 0; i < kTunnelDispatchQuantum - 2; ++i)
        tunnelPrevDownStreamPause(path[kB], l);
    closeHere(path[kA], l);
    tunnelNextUpStreamInit(path[kB], l);
    makeTransparent(path[kB], l);
    discard wloopProcessEvents(env->loop, 0);
    // B(Finish) was the last event this turn. Only the stale C(Init) and
    // the observer should still hold the logically dead allocation.
    twfRequire(! lineIsAlive(l) && linePendingDispatchCount(l) == 1 && twfLineRefCount(l) == 2,
               "Finish queued a redundant delivery to an uninitialized slot");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "", "late Init or Finish entered an uninitialized slot");
    checkDeath(l);
}

static bool transparent_predecessor;

static void startAfterReply(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownStreamPayload(t, l, buf);
    tunnelNextUpStreamInit(t, l);
    if (transparent_predecessor)
        makeTransparent(t, l);
}

static void forwardThenClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(! lineTunnelIsAttached(l, path[kD]) && linePendingDispatchCount(l) == 1,
               "D's Init did not wait for the worker FIFO");
    tunnelNextUpStreamPayload(t, l, buf);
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
        tunnelNextUpStreamPause(t, l);
    tunnelNextUpStreamPayload(t, l, buf);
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
            tunnelNextUpStreamInit(path[kA], l);
            preliminary_pauses = turn_limits[i];
            pause_count        = 0;
            tunnelDownStreamPayload(path[kC], l, payload(l, 'x'));
            twfRequire(pause_count == preliminary_pauses, "lost a signal before the pending Init");
            if (preliminary_pauses == kTunnelDispatchQuantum - 1)
                twfRequire(lineTunnelIsAttached(l, path[kC]) && ! lineTunnelIsAttached(l, path[kD]) &&
                               linePendingDispatchCount(l) == 4 && wloopDeferPending(&env->worker.dispatch.wake),
                           "last event of the turn retired C before D could initialize");
            if (wloopDeferPending(&env->worker.dispatch.wake))
                discard wloopProcessEvents(env->loop, 0);
            twfRequireEqualText(events.seq, transparent ? "ixDA" : "ixCDA", "Finish overtook D's Init or payload");
            checkDeath(l);
        }
    }
    path[kA]->fnPayloadD = payloadDown;
    path[kB]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadD = payloadDown;
    path[kD]->fnInitU    = initUp;
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static void replyAndClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < preliminary_pauses; ++i)
        tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamPayload(t, l, buf);
    closeHere(t, l);
}

static void replayBehindFinish(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRecord(&events, '[');
    tunnelDownStreamPause(t, l);
    checkProtectedState(t, l);
    twfRequire(linePendingDispatchCount(l) == 2, "queued Finish or later Pause entered the payload callback");
    tunnelPrevDownStreamPayload(t, l, buf);
    twfRecord(&events, ']');
}

static void caseQueuedFinish(twf_worker_env_t *env)
{
    twfSetCase("self-directed Pause cannot pull a queued downstream Finish into Payload");
    path[kB]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kC]->fnPayloadU = replyAndClose;
    path[kB]->fnPauseD   = countPause;
    path[kB]->fnPayloadD = replayBehindFinish;
    for (unsigned i = 0; i < ARRAY_SIZE(turn_limits); ++i)
    {
        events             = (twf_trace_t) {0};
        preliminary_pauses = turn_limits[i];
        pause_count        = 0;
        line_t *l          = createLine(path[kA]);
        tunnelNextUpStreamInit(path[kA], l);
        tunnelNextUpStreamPayload(path[kA], l, payload(l, 'x'));
        if (wloopDeferPending(&env->worker.dispatch.wake))
            discard wloopProcessEvents(env->loop, 0);
        twfRequireEqualText(events.seq, "DE[x]BA", "Finish interrupted the payload");
        twfRequire(pause_count == preliminary_pauses, "a stale Pause reached a finished slot");
        checkDeath(l);
    }
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
    path[kB]->fnPauseD   = tunnelDefaultDownStreamPause;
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
    tunnelNextUpStreamInit(path[kA], l);
    twfRequireEqualText(events.seq, "[c]BA", "Init ran twice or Finish reached an uninitialized side");
    checkDeath(l);
    path[kB]->fnInitU = initUp;
    path[kC]->fnInitU = initUp;
}

static void sendThenClose(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownStreamPayload(t, l, buf);
    closeHere(t, l);
    twfRequire(lineCanStartWork(l, t->prev) && ! lineCanStartWork(l, t), "close changed the wrong slot");
    twfRequire(! lineTunnelIsAttached(l, t) && lineTunnelIsAttached(l, t->prev), "close did not retire the sender");
    // Deliberately probe stale work while the earlier payload and Finish are still queued.
    tunnelPrevDownStreamEst(t, l);
    tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamResume(t, l);
    tunnelPrevDownStreamFinish(t, l);
    twfRequire(linePendingDispatchCount(l) == 2, "stale sender added another Finish");
    const uint32_t recycled = twfRecycleCount();
    tunnelPrevDownStreamPayload(t, l, payload(l, '!'));
    twfRequireEqualU32(twfRecycleCount(), recycled + 1, "closed line retained a new payload");
}

static void caseClosePayload(void)
{
    twfSetCase("a retired sender cannot add work behind its final payload and Finish");
    events               = (twf_trace_t) {0};
    path[kC]->fnPayloadU = sendThenClose;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'z'));
    // Upstream Finish is synchronous. The reply and downstream Finish wait for unwind.
    twfRequireEqualText(events.seq, "[DE]zBA", "requested close lost earlier work or admitted later work");
    checkDeath(l);
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static void closeAfterBatch(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamPayload(t, l, buf);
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
    twfRequire(loss->line->dispatch_depth == 0 && lineCanStartWork(loss->line, loss->owner),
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
    path[kA]->fnPauseD = countPause;
    line_t *l          = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    /* Queue an independent owner event first. It runs after the active
     * stack unwinds but before dispatch resumes its older deferred work. */
    independent_loss_t loss = {.line = l, .owner = first->prev};
    lineRef(l);
    twfRequire(wloopDefer(env->loop, &loss.wake, retireOnWorker, &loss), "could not queue independent loss");
    tunnelNextUpStreamPayload(path[kA], l, payload(l, '!'));
    twfRequire(pause_count == kTunnelDispatchQuantum && linePendingDispatchCount(l) == 2 &&
                   ! lineCanStartWork(l, first) && lineCanStartWork(l, loss.owner),
               "incorrect participants before yield");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(
        events.seq, endpoint ? "CDE" : "[DE]A", "payload crossed a retired slot or Finish was repeated");
    checkDeath(l);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static void yieldAfterBatch(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (*(const char *) sbufGetRawPtr(buf) == 'n')
    {
        discard consume(l, buf);
        return;
    }
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(t, l);
    tunnelPrevDownStreamPayload(t, l, buf);
}

static void caseYield(twf_worker_env_t *env)
{
    twfSetCase("a fresh read cannot pass a queued write across a worker yield");
    pause_count          = 0;
    events               = (twf_trace_t) {0};
    path[kA]->fnPauseD   = countPause;
    path[kE]->fnPayloadU = yieldAfterBatch;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'o'));
    twfRequire(pause_count == kTunnelDispatchQuantum && linePendingDispatchCount(l) == 1 &&
                   wloopDeferPending(&env->worker.dispatch.wake),
               "yield did not retain the suffix");
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'n'));
    twfRequireEqualText(events.seq, "[]", "a later read ran before pending data");
    twfRequire(twfLineRefCount(l) == 4 && env->worker.dispatch.budget.used.bytes == 2,
               "queued messages did not retain both buffers and references");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[]o[n]", "read delivery crossed the earlier write");
    twfRequire(! wloopDeferPending(&env->worker.dispatch.wake) && linePendingDispatchCount(l) == 0 &&
                   env->worker.dispatch.budget.used.charge == 0,
               "drain left a wakeup or charged buffer");
    closeHere(path[kA], l);
    checkDeath(l);
}

/* B borrows L1 and owns L2. Its input on L1 changes the destination on
 * L2 again before the worker can deliver through the transparent C. */
static void sendCompanionDatagram(tunnel_t *t, line_t *l)
{
    for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
        tunnelPrevDownStreamPause(t, l);
    routing_context_t *route      = lineGetRoutingContext(other_line);
    char               borrowed[] = "first";
    addresscontextDomainSetConstMem(&route->src_ctx, borrowed, 5);
    twfRequire(addresscontextSetObservedDomain(&route->dest_ctx, (const uint8_t *) "seen", 4), "missing observation");
    route->local_listener_port = 101;
    route->peer_source_port    = 202;
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'u'));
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
    twfSetCase("companion datagram owns its route through yield, retirement and charge refusal");
    buffer_budget_t           *budget = &env->worker.dispatch.budget;
    const buffer_budget_cost_t saved  = bufferbudgetGetLimits(budget);
    path[kA]->fnPauseD                = countPause;
    path[kB]->fnPauseU                = sendCompanionDatagram;
    path[kD]->fnPayloadU              = receiveCompanionDatagram;
    line_t *root                      = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], root);
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        const bool cancel        = mode == 2;
        const bool refuse        = mode == 3;
        events                   = (twf_trace_t) {0};
        other_line               = createLine(path[kB]);
        routing_context_t *route = lineGetRoutingContext(other_line);
        twfRequire(addresscontextSetIpAddressPortProtocol(&route->dest_ctx, "127.0.0.2", 53, IP_PROTO_UDP),
                   "invalid datagram endpoint");
        if (mode == 1)
            addresscontextSetTransportOffer(&route->dest_ctx, kAddressContextTransportBoth);
        tunnelNextUpStreamInit(path[kB], other_line);
        makeTransparent(path[kC], other_line);
        sbuf_t      *sample = payload(other_line, 'u');
        const size_t charge = sbufGetQueueCharge(sample) + sizeof(*route) + sizeof("first") + sizeof("seen");
        lineReuseBuffer(other_line, sample);
        bufferbudgetInit(budget, (buffer_budget_cost_t) {.bytes = 1, .charge = charge - refuse});
        tunnelNextUpStreamPause(path[kA], root);
        if (refuse)
            twfRequire(! lineIsAlive(other_line) && lineIsAlive(root), "route charge did not close only L2");
        else
        {
            twfRequire(budget->used.charge == charge && linePendingDispatchCount(other_line) == 1,
                       "datagram route was not charged through the yield");
            if (cancel)
                closeHere(path[kD], other_line);
        }
        discard wloopProcessEvents(env->loop, 0);
        if (! refuse && ! cancel)
        {
            twfRequireEqualText(events.seq, "u", "lost companion datagram");
            twfRequire(route->src_ctx.domain == NULL && route->dest_ctx.domain != NULL &&
                           strcmp(route->dest_ctx.domain, "later") == 0 && route->local_listener_port == 303 &&
                           route->peer_source_port == 404,
                       "delivery changed the current route");
            closeHere(path[kB], other_line);
        }
        checkDeath(other_line);
        bufferbudgetAssertEmpty(budget);
    }
    bufferbudgetInit(budget, saved);
    other_line = NULL;
    closeHere(path[kA], root);
    checkDeath(root);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
}

static line_t *refused_children[kTunnelDispatchQuantum + 1];

static void fillBothQueues(tunnel_t *t, line_t *l)
{
    tunnelNextUpStreamInit(t, other_line);
    tunnelNextUpStreamPayload(t, other_line, payload(other_line, 'x'));
    closeHere(t, other_line);
    for (unsigned i = 3; i < kTunnelDispatchEntryLimit; ++i)
        tunnelNextUpStreamPause(t, l);

    /* More refusals than a turn can settle. Neither the accepted work
     * nor the oldest refused child should have to wait for a quiet turn. */
    for (unsigned i = 0; i < ARRAY_SIZE(refused_children); ++i)
    {
        refused_children[i] = createLine(t);
        tunnelNextUpStreamInit(t, refused_children[i]);
        twfRequire(refused_children[i]->aborting, "full FIFO accepted a child");
    }
}

static void caseDispatchFairness(twf_worker_env_t *env)
{
    twfSetCase("accepted flow and oldest refused lines make progress in the same bounded turn");
    events               = (twf_trace_t) {0};
    pause_count          = 0;
    path[kA]->fnPauseD   = fillBothQueues;
    path[kA]->fnFinD     = cleanup;
    path[kB]->fnInitU    = attach;
    path[kB]->fnPauseU   = countPause;
    path[kB]->fnPayloadU = respond;
    line_t *root         = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], root);
    other_line        = createLine(path[kA]);
    path[kB]->fnInitU = recordOtherInit;
    tunnelPrevDownStreamPause(path[kB], root);

    twfRequireEqualText(events.seq, "ixB", "forced cleanup starved an admitted Init, payload and close");
    twfRequire(! lineIsAlive(refused_children[0]), "newer refusals starved the oldest child");
    unsigned cleaned = 0;
    while (cleaned < ARRAY_SIZE(refused_children) && ! lineIsAlive(refused_children[cleaned]))
        ++cleaned;
    twfRequire(cleaned + 3 + pause_count == kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake),
               "forced cleanup and flow did not share the turn limit");
    checkDeath(other_line);
    other_line = NULL;

    for (unsigned i = 0;
         i <= kTunnelDispatchEntryLimit / kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake);
         ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualU32(pause_count, kTunnelDispatchEntryLimit - 3, "lost admitted work after a yield");
    for (unsigned i = 0; i < ARRAY_SIZE(refused_children); ++i)
        checkDeath(refused_children[i]);
    closeHere(path[kA], root);
    checkDeath(root);
    bufferbudgetAssertEmpty(&env->worker.dispatch.budget);
    path[kA]->fnPauseD   = recordPause;
    path[kA]->fnFinD     = finishDown;
    path[kB]->fnInitU    = initUp;
    path[kB]->fnPauseU   = tunnelDefaultUpStreamPause;
    path[kB]->fnPayloadU = observeUp;
}

static line_t *refused_line;

static void overload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (sbufGetLength(buf) != 0)
    {
        for (unsigned i = 0; i < kTunnelDispatchEntryLimit; ++i)
            tunnelPrevDownStreamPause(t, l);
        // An ordinary Init cannot borrow control capacity. Closing a
        // different owned line remains possible without nesting cleanup.
        tunnelUpStreamInit(path[kB], refused_line);
        twfRequire(refused_line->aborting && ! lineTunnelIsAttached(refused_line, path[kB]), "a full FIFO ran Init");
        tunnelCloseFrom(t, other_line, recordCleanup);
        checkProtectedState(t, other_line);
        twfRequire(! lineCanStartWork(other_line, t) && ! other_line->aborting &&
                       linePendingDispatchCount(other_line) == 1,
                   "control reserve failed to queue an independent close");
    }
    tunnelPrevDownStreamPayload(t, l, buf);
    twfRequire(l->aborting && ! lineCanStartWork(l, t) && lineTunnelIsAttached(l, t),
               "overflow lost cleanup or reentered the sender");
}

static void caseOverflow(twf_worker_env_t *env, bool full)
{
    twfSetCase(full ? "a full FIFO refuses a companion Init and retains an ordered close"
                    : "one empty write exceeds retained allocation limit");
    events               = (twf_trace_t) {0};
    path[kE]->fnPayloadU = overload;
    other_line           = createLine(path[full ? kE : kA]);
    /* A resolver creating its own upstream line can have an application
     * neighbor on the left that has never participated in this flow. */
    tunnel_t *owner = full ? path[kA] : path[kB];
    outer_line      = createLine(owner);
    tunnelNextUpStreamInit(owner, outer_line);
    if (full)
        refused_line = createLine(path[kA]);
    else
        tunnelNextUpStreamInit(path[kA], other_line);
    sbuf_t *buf = full ? payload(outer_line, '!') : bufferpoolGetBestFit(env->pool, kTunnelDispatchChargeLimit, 0);
    if (! full)
        sbufSetLength(buf, 0);
    tunnelNextUpStreamPayload(owner, outer_line, buf);
    twfRequireEqualText(
        events.seq, full ? "[]ABCDEA" : "CDEB", "refused payload escaped or overflow failed to settle the exact path");
    twfRequire(! lineIsAlive(outer_line) && lineIsAlive(other_line) && ! other_line->aborting,
               "overload did not isolate the affected stream");
    if (full)
        twfRequire(linePendingDispatchCount(outer_line) != 0 && twfLineRefCount(outer_line) > 1,
                   "stale queue lost its physical holds");
    for (unsigned i = 0;
         i <= kTunnelDispatchEntryLimit / kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake);
         ++i)
        discard wloopProcessEvents(env->loop, 0);
    checkDeath(outer_line);
    if (full)
    {
        twfRequireEqualText(events.seq, "[]ABCDEAk", "the reserved control never settled");
        checkDeath(refused_line);
        refused_line = NULL;
    }
    else
        closeHere(path[kA], other_line);
    checkDeath(other_line);
    outer_line = other_line = NULL;
    path[kE]->fnPayloadU    = respond;
    path[kA]->fnPauseD      = recordPause;
}

static void caseTransparentAndReuse(wloop_t *loop)
{
    twfSetCase("transition between enqueue and delivery, then reuse the same pooled line");
    events               = (twf_trace_t) {0};
    path[kD]->fnPayloadU = transitionAfterForward;
    path[kE]->fnPayloadU = tunnelPrevDownStreamPayload;
    line_t *l            = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], l);
    tunnelNextUpStreamPayload(path[kA], l, payload(l, 'y'));
    checkTransparent(path[kD], l);
    closeHere(path[kA], l);
    twfRequireEqualText(events.seq, "[]yBCE", "queued delivery or Finish invoked the retired protocol");
    checkDeath(l);

    line_t *fresh = createLine(path[kA]);
#if BYPASS_GENERIC_POOL != 1
    twfRequire(fresh == l, "fixture did not exercise pooled reuse");
#endif
    tunnelNextUpStreamInit(path[kA], fresh);
    wloopProcessEvents(loop, 0);
    twfRequire(lineCanStartWork(fresh, path[kA]), "stale work closed a reused line");
    closeHere(path[kA], fresh);
    twfRequireEqualText(events.seq, "[]yBCEBCDE", "stale events or participant state survived reuse");
    checkDeath(fresh);
    path[kD]->fnPayloadU = tunnelDefaultUpStreamPayload;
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

static unsigned overflow_cleanups;

static void cleanupAtCapacity(tunnel_t *t, line_t *l)
{
    twfRequire(l == other_line && l->aborting && ! lineCanStartWork(l, t), "missing forced cleanup after refusal");
    ++overflow_cleanups;
}

static void saturatePacketQueue(tunnel_t *sink, line_t *packet, sbuf_t *buf)
{
    for (unsigned i = 0; i < kTunnelDispatchEntryLimit + kTunnelDispatchControlReserve; ++i)
        tunnelPrevDownStreamPause(sink, packet);
    uint32_t before = twfRecycleCount();
    tunnelPrevDownStreamPayload(sink, packet, buf);
    twfRequire(twfRecycleCount() == before + 1, "full packet queue retained refused data");
    tunnelPrevDownStreamFinish(sink, packet);
    tunnelPrevDownStreamFinish(sink, packet);
    twfRequire(packet_finishes == 0, "queue pressure caused recursive packet Finish");
    tunnelCloseFrom(sink, other_line, cleanupAtCapacity);
    tunnelCloseFrom(sink, other_line, unexpectedCleanup);
    twfRequire(other_line->aborting && overflow_cleanups == 0 && linePendingDispatchCount(other_line) == 0,
               "a full control reserve interrupted the packet or lost the close obligation");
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
    tunnelUpStreamPayload(sink, packet, payload(packet, 'p'));
    addresscontextDomainSetByString(&route->dest_ctx, "changed.test");
    addresscontextReset(&route->src_ctx);
    route->peer_source_port = 78;
}

static void publishFromNormalLine(tunnel_t *source, line_t *l)
{
    line_t *packet = tunnelchainGetWorkerPacketLine(tunnelGetChain(source), lineGetWID(l));
    sendPacket(source->next, packet);
    twfRequire(packet_count == 0 && linePendingDispatchCount(packet) == 1 && twfLineRefCount(packet) == 2,
               "an idle packet line interrupted the normal callback or lost its reference");
}

static void queuePacketPair(tunnel_t *source, line_t *packet, sbuf_t *buf)
{
    /* The source remains active. Replies generated by the transform
     * itself would be canceled when it bypasses its packet slot. */
    tunnelNextUpStreamPayload(source, packet, buf);
    tunnelNextUpStreamPayload(source, packet, payload(packet, 'y'));
    tunnelUpStreamPayload(source->next->next, packet, payload(packet, 'h'));
}

static void bypassWithWaitingOutput(tunnel_t *t, line_t *packet, sbuf_t *buf)
{
    tunnelBypassLine(t, packet);
    tunnelNextUpStreamPayload(t, packet, buf);
    twfRequire(events.len == 0, "a queued packet header interrupted the forwarding callback");
}

static void casePacketOrder(tunnel_t *source, tunnel_t *relay, tunnel_t *sink, line_t *packet)
{
    twfSetCase("a normal-to-packet handoff queues a snapshot even on an idle packet line");
    line_t *normal = lineCreateForTunnel(source, 0);
    lineRef(normal);
    source->fnPauseD = publishFromNormalLine;
    sink->fnPayloadU = packetReply;
    tunnelDownStreamPause(source, normal);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1 &&
                   strcmp(packet->routing_context.dest_ctx.domain, "changed.test") == 0,
               "packet handoff changed the source's later context");
    tunnelCloseFrom(source, normal, NULL);
    twfRequireOwnedLineReclaimed(normal, "normal source of a packet");
    packet_count     = 0;
    source->fnPauseD = countPause;

    twfSetCase("pending packet input stays behind the bypassed transform's output");
    events             = (twf_trace_t) {0};
    source->fnPayloadD = queuePacketPair;
    relay->fnPayloadU  = bypassWithWaitingOutput;
    sink->fnPayloadU   = respond;
    tunnelDownStreamPayload(source, packet, payload(packet, 'x'));
    twfRequireEqualText(events.seq, "hxy", "packet bypass changed receiver order after queueing the body");
    twfRequire(linePendingDispatchCount(packet) == 0 && twfLineRefCount(packet) == 1,
               "packet handoff retained a delivery");
    source->fnPayloadD = packetReply;
}

static void closeBeforeDrain(tunnel_t *t, line_t *l)
{
    discard l;
    tunnelCloseFrom(t, other_line, recordCleanup);
}

static void casePacketAndStop(twf_worker_env_t *env)
{
    twfSetCase("mixed packet and normal line fixture");
    node_t          node   = {.type = (char *) "DispatchPacket", .layer_group = kNodeLayer3};
    tunnel_chain_t *chain  = tunnelchainCreate(1);
    tunnel_t       *source = tunnelCreate(&node, 0, 0);
    tunnel_t       *first  = tunnelCreate(&node, 0, 0);
    tunnel_t       *relay  = tunnelCreate(&node, 0, 0);
    tunnel_t       *sink   = tunnelCreate(&node, 0, 0);
    twfRequire(source != NULL && first != NULL && relay != NULL && sink != NULL, "packet tunnels unavailable");
    tunnelBind(source, first);
    tunnelBind(first, relay);
    tunnelBind(relay, sink);
    tunnelchainInsert(chain, source);
    tunnelchainInsert(chain, first);
    tunnelchainInsert(chain, relay);
    tunnelchainInsert(chain, sink);
    uint32_t offset = 0;
    source->onIndex(source, 0, &offset);
    first->onIndex(first, 1, &offset);
    relay->onIndex(relay, 2, &offset);
    sink->onIndex(sink, 3, &offset);
    source->fnPayloadD          = packetReply;
    source->fnFinD              = stopPacketSource;
    chain->contains_packet_node = true;
    tunnelchainFinalize(chain);
    line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    casePacketOrder(source, first, sink, packet);
    twfSetCase("packet snapshots, persistent lifetime and pending work at quiescence");
    sink->fnPayloadU = saturatePacketQueue;
    other_line       = lineCreateForTunnel(sink, 0);
    lineRef(other_line);
    tunnelUpStreamPayload(sink, packet, payload(packet, 'p'));
    for (unsigned i = 0; i <= (kTunnelDispatchEntryLimit + kTunnelDispatchControlReserve) / kTunnelDispatchQuantum &&
                         linePendingDispatchCount(packet) != 0;
         ++i)
        discard wloopProcessEvents(env->loop, 0);
    twfRequire(packet_finishes == 1 && twfLineRefCount(packet) == 1, "saturated packet queue lost or repeated Finish");
    twfRequire(overflow_cleanups == 1 && ! lineIsAlive(other_line), "lost or repeated cleanup at control capacity");
    twfRequireOwnedLineReclaimed(other_line, "full control reserve");
    other_line       = NULL;
    sink->fnPayloadU = yieldAfterBatch;
    sendPacket(sink, packet);
    twfRequire(packet_count == 0 && twfLineRefCount(packet) == 2, "reply did not wait for the next turn");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(packet_count == 1 && twfLineRefCount(packet) == 1 &&
                   strcmp(packet->routing_context.dest_ctx.domain, "changed.test") == 0 &&
                   packet->routing_context.peer_source_port == 78,
               "packet delivery clobbered the current route");
    relay->fnPayloadU = yieldAfterBatch;
    sendPacket(relay, packet);
    twfRequire(linePendingDispatchCount(packet) == 1, "expected a generated reply waiting for delivery");
    tunnelBypassLine(relay, packet);
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! tunnelIsActiveForLine(relay, packet) && packet_count == 1 && twfLineRefCount(packet) == 1,
               "bypassing a packet transform leaked or delivered its stale reply");
    sendPacket(sink, packet);
    // A pending packet wake leaves an ordered close waiting at quiescence.
    outer_line = createLine(path[kA]);
    other_line = createLine(path[kA]);
    tunnelNextUpStreamInit(path[kA], outer_line);
    tunnelNextUpStreamInit(path[kA], other_line);
    path[kB]->fnEstD = closeBeforeDrain;
    tunnelPrevDownStreamEst(path[kC], outer_line);
    path[kB]->fnEstD = tunnelDefaultDownStreamEst;
    twfRequire(! lineCanStartWork(other_line, path[kB]) && linePendingDispatchCount(other_line) == 1,
               "missing queued close at quiescence");
    checkProtectedState(path[kB], other_line);
    makeTransparent(path[kD], other_line);
    checkTransparent(path[kD], other_line);
    tunnelDispatchQuiesce(&env->worker);
    closeHere(path[kA], outer_line);
    twfRequire(! lineIsAlive(outer_line) && linePendingDispatchCount(packet) == 1 &&
                   linePendingDispatchCount(other_line) == 1,
               "local close ran unrelated queue cleanup before worker drain");
    events = (twf_trace_t) {0};
    tunnelDispatchDrain(&env->worker);
    twfRequireEqualText(events.seq, "kCEA", "drain ran a transparent protocol or lost a queued destructor");
    checkDeath(outer_line);
    checkDeath(other_line);
    outer_line = other_line = NULL;
    twfRequire(packet_count == 1 && lineIsAlive(packet) && twfLineRefCount(packet) == 1,
               "drain delivered a stale reply or released the chain's reference");
    twfRequireNoLeakedBuffers();
    tunnelchainDestroy(chain);
    tunnelDestroy(source);
    tunnelDestroy(first);
    tunnelDestroy(relay);
    tunnelDestroy(sink);
}

int main(void)
{
    twfSetCase("linear path admission");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 0);
    node_t          node   = {.type = (char *) "DispatchTest", .layer_group = kNodeLayer4};
    tunnel_chain_t *chain  = tunnelchainCreate(1);
    uint32_t        offset = 0;
    /* A path can visit a sparse subset of the chain in either index order. */
    const uint16_t indices[kCount] = {0, 63, 128, 64, kMaxChainLen - 1};
    for (uint16_t i = 0; i < kCount; ++i)
    {
        tunnel_t *t = tunnelCreate(&node, 0, 1);
        twfRequire(t != NULL, "fixture tunnel allocation failed");
        path[i] = t;
        if (i != kA)
            tunnelBind(path[i - 1], t);
        tunnelchainInsert(chain, t);
        t->onIndex(t, indices[i], &offset);
        t->fnInitU    = initUp;
        t->fnFinU     = finishUp;
        t->fnFinD     = finishDown;
        t->fnPayloadD = payloadDown;
    }
    path[kA]->fnEstD     = estDown;
    path[kA]->fnPauseD   = recordPause;
    path[kA]->fnResumeD  = resumeDown;
    path[kB]->fnPayloadU = observeUp;
    path[kE]->fnPayloadU = respond;
    tunnelchainFinalize(chain);
    twfRequire(chain->finalized, "chain finalization failed");
    caseFifo();
    caseCrossLine();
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
    caseBacklogLimit(&env);
    caseFinishBehindHeader();
    caseTransparentOrder(&env, false);
    caseTransparentOrder(&env, true);
    caseQueuedHeader(&env);
    caseTransparentWhileForwarding(&env, true);
    caseTransparentWhileForwarding(&env, false);
    caseReverseThenForward();
    caseMiddleCreator();
    caseOrderedClose(&env);
    caseQueuedHandoff();
    caseQueuedFinish(&env);
    caseDeferredPredecessor(&env);
    caseFinishBehindInit(&env);
    caseCloseInit();
    caseClosePayload();
    caseIndependentLoss(&env, true);
    caseIndependentLoss(&env, false);
    caseYield(&env);
    caseDatagramRoute(&env);
    caseDispatchFairness(&env);
    caseOverflow(&env, true);
    caseOverflow(&env, false);
    caseTransparentAndReuse(env.loop);
    casePacketAndStop(&env);
    twfRequireEqualU32(masterpoolGetCheckedOut(chain->masterpool_line_pool), 0, "line pool retained a checkout");
    tunnelchainDestroy(chain);
    for (unsigned i = 0; i < kCount; ++i)
        tunnelDestroy(path[i]);
    twfWorkerEnvTeardown(&env);
    return 0;
}
