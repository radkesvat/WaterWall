#pragma once

/* waterwall.tunnel_dispatch_unit. The wake and an independent deferred
 * root run on the same worker in one poll. The second loop shares its WID. */
#include "routed_payload.h"
#include "wloop_internal.h"
#include <fcntl.h>
#include <unistd.h>

typedef enum
{
    kCloseDuringFifo,
    kCloseDuringFeedback,
    kFeedbackOnly
} feedback_case_t;

typedef struct
{
    twf_worker_env_t      *env;
    line_t                *carrier, *child, *quiet;
    tunnel_feedback_wait_t inherited, reads, canceled, independent;
    unsigned               submitted, delivered, requested_decisions, decisions;
    bool                   returned, observed, interleaved;
    wio_t                 *first, *second;
    int                    descriptors[2];
    unsigned               notifications;
    feedback_case_t        feedback_case;
} boundary_trace_t;

static boundary_trace_t boundary;

static void observeOwner(void)
{
    twfRequire(boundary.returned && tryGetCurrentWorker() == &boundary.env->worker &&
                   wloopCurrentThreadInNormalCallback(boundary.env->loop),
               "queued work interrupted the root or ran outside the worker's normal authority");
}

static void observeBoundaryPause(tunnel_t *t, line_t *line)
{
    observeOwner();
    twfRequire(t == path[kA], "wrong queued receiver");
    ++boundary.delivered;
    if (line == boundary.carrier && boundary.delivered == boundary.submitted)
    {
        // This response is appended after both owner decisions were registered.
        tunnelNextUpstreamResume(t, line);
        twfRequire(boundary.delivered == boundary.submitted, "reverse feedback nested during settlement");
    }
}

static void cascadeToChild(tunnel_t *t, line_t *line)
{
    observeOwner();
    twfRequire(line == boundary.carrier && t == path[kB], "wrong carrier response");
    ++boundary.delivered;
    tunnelPrevDownstreamPause(t, boundary.child);
}

static void prepareBoundaryBurst(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(! boundary.returned && line == boundary.carrier, "fresh root did not enter inline");
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < boundary.submitted; ++i)
        tunnelPrevDownstreamPause(t, line);
}

static void afterCarrierFeedback(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.child && boundary.delivered == boundary.submitted + 2 &&
                   tunnelDispatchCanStartBatch(boundary.child) && tunnelDispatchCanStartBatch(boundary.carrier) &&
                   ! tunnelFeedbackPending(&boundary.inherited) && boundary.decisions++ == 1,
               "a dependent decision skipped the carrier or a cascading child response");
}

static void continueChild(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.child && ! boundary.decisions++ && tunnelFeedbackPending(&boundary.inherited),
               "an earlier wait on the carrier held an independent child continuation");
}

static void observeQuietLine(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.quiet && ! boundary.observed && tunnelDispatchCanStartBatch(boundary.quiet),
               "unrelated backlog blocked an independent producer");
    boundary.observed = true;
}

static void rejectDecision(void *userdata)
{
    discard userdata;
    twfRequire(false, "canceled feedback ran");
}

static void burstInControl(void *userdata)
{
    wloop_t *loop = userdata;
    twfRequire(! wloopCurrentThreadInNormalCallback(loop), "control inherited normal admission");
    tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'b'));
    twfRequire(lineRunnableEventCount(boundary.carrier) == boundary.submitted && ! boundary.delivered,
               "a callback observed its own queued response");
    twfRequire(! tunnelPayloadBatchShouldYield(boundary.carrier, true, 1) &&
                   ! tunnelPayloadBatchShouldYield(boundary.carrier, false, 1),
               "queued controls were counted as queued payloads");
    twfRequire(tunnelLinkedDeliveryPending(boundary.carrier, boundary.child, true) &&
                   tunnelLinkedDeliveryPending(boundary.child, boundary.carrier, true),
               "linked delivery missed runnable feedback on the source or destination");
}

static void submitBurst(wevent_t *ev)
{
    wloop_t *loop = ev->loop;
    wloopInvokeControlCallback(loop, burstInControl, loop);
    twfRequire(wloopCurrentThreadInNormalCallback(loop) && ! boundary.delivered,
               "nested control return lost authority or drained a partial wake");
    twfRequire(tunnelAfterLinkedPayload(
                   boundary.child, boundary.carrier, true, &boundary.inherited, afterCarrierFeedback, boundary.child) &&
                   tunnelContinue(boundary.child, &boundary.canceled, rejectDecision, NULL) &&
                   tunnelContinue(boundary.child, &boundary.reads, continueChild, boundary.child),
               "independent registration failed");
    twfRequire(tunnelContinue(boundary.child, &boundary.reads, continueChild, boundary.child) &&
                   ! tunnelContinue(boundary.child, &boundary.reads, rejectDecision, NULL),
               "feedback coalescing or conflict handling failed");
    tunnelCancelFeedback(&boundary.canceled);
    tunnelCancelFeedback(&boundary.canceled);

    // Reuse the canceled record on another line while its carrier is still busy.
    twfRequire(
        tunnelAfterLinkedPayload(boundary.quiet, boundary.carrier, true, &boundary.canceled, rejectDecision, NULL) &&
            tunnelContinue(boundary.quiet, &boundary.independent, observeQuietLine, boundary.quiet),
        "failed to queue an independent decision alongside a linked wait");
}

static void submitBurstSuffix(wevent_t *ev)
{
    discard ev;
    // The independent continuation must run at this exit even when the carrier yields.
    tunnelCancelFeedback(&boundary.canceled);
    twfRequire(boundary.delivered == 0 && ! boundary.observed && boundary.decisions == 0,
               "work escaped between events of one wake");
    boundary.returned = true;
}

static void observeNewRoot(void *userdata)
{
    const unsigned total = boundary.submitted + 2;
    twfRequire(userdata == &boundary && boundary.observed && boundary.delivered == min(total, kTunnelDispatchQuantum),
               "first exit did not honor exactly one FIFO quantum and the independent line");
    if (total > kTunnelDispatchQuantum)
    {
        twfRequire(boundary.decisions == 1 && wloopDeferPending(&boundary.env->worker.dispatch.wake),
                   "a linked delivery ran early or held an independent turn");
        boundary.observed = false;
        twfRequire(tunnelContinue(boundary.quiet, &boundary.independent, observeQuietLine, boundary.quiet),
                   "new unrelated decision refused during a yield");
    }
}

static void crossLoopRoot(void *userdata)
{
    wloop_t *owner = boundary.env->loop;
    twfRequire(wloopCurrentThreadInNormalCallback(userdata) && ! wloopCurrentThreadInNormalCallback(owner),
               "different loop inherited target authority");
    wloopInvokeControlCallback(owner, burstInControl, owner);
    twfRequire(wloopCurrentThreadInNormalCallback(userdata) && ! boundary.delivered,
               "nested target serviced a foreign root");
}

static void releaseQuietInput(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    if (line == boundary.child)
    {
        twfRequire(reason == kLineCleanupAbort && boundary.returned, "Abort interrupted its requesting callback");
        tunnelUnblockUpstreamPayload(t, boundary.quiet);
    }
    cleanup(t, line, reason);
}

static void abortDuringTurn(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    const char byte = consume(line, buf);
    if (byte == 'a')
    {
        tunnelFailLine(t, boundary.child);
        boundary.returned = true;
    }
    else if (byte == 'b' || byte == 'c')
        twfRequire(! lineIsAlive(boundary.child), "a new turn began before Abort settled");
}

/* Processing a on X aborts Y. Cleanup of Y wakes Z with b while X
 * still owns this turn. Queue X again for c only after Z is ready. */
static void caseAbortBeforeRotation(twf_worker_env_t *env)
{
    twfSetCase("Abort wakes a parked line before rotating the current line, including at a yield");
    path[kB]->fnPayloadU    = abortDuringTurn;
    path[kB]->onLineCleanup = releaseQuietInput;
    for (unsigned yield = 0; yield < 2; ++yield)
    {
        events = abort_order = (twf_trace_t) {0};
        boundary             = (boundary_trace_t) {0};
        line_t *lines[3];
        for (size_t i = 0; i < ARRAY_SIZE(lines); ++i)
        {
            lines[i] = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], lines[i]);
        }
        line_t *busy   = lines[0];
        boundary.child = lines[1];
        boundary.quiet = lines[2];
        tunnelBlockUpstreamPayload(path[kB], boundary.quiet);
        tunnelNextUpstreamPayload(path[kA], boundary.quiet, payload(boundary.quiet, 'b'));
        tunnelBlockUpstreamPayload(path[kB], busy);
        const unsigned prefix = yield ? kTunnelDispatchQuantum - 1 : 0;
        for (unsigned i = 0; i < prefix; ++i)
            tunnelNextUpstreamPayload(path[kA], busy, payload(busy, 'p'));
        tunnelNextUpstreamPayload(path[kA], busy, payload(busy, 'a'));
        tunnelNextUpstreamPayload(path[kA], busy, payload(busy, 'c'));
        tunnelUnblockUpstreamPayload(path[kB], busy);
        twfRequireEqualText(abort_order.seq, "BCDEA", "Abort did not finish in the issuing turn");
        if (yield)
        {
            twfRequire(events.len == kTunnelDispatchQuantum && wloopDeferPending(&env->worker.dispatch.wake),
                       "Abort renewed the event budget or lost the continuation");
            twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "could not run the rotation continuation");
        }
        twfRequireEqualText(events.seq + prefix, "abc", "the current line overtook the line woken by Abort");
        closeHere(path[kA], busy);
        closeHere(path[kA], boundary.quiet);
        for (size_t i = 0; i < ARRAY_SIZE(lines); ++i)
            checkDeath(lines[i]);
    }
    path[kB]->onLineCleanup = cleanup;
}

/* X.a, Y.b, X.c and X.a, X.c, Y.b produce the same two ready queues.
 * If X is parked until Y is ready, reopening X puts it behind Y. */
static void queueRotation(tunnel_t *t, line_t *x, sbuf_t *buf)
{
    line_t *y = boundary.quiet;
    if (boundary.submitted)
        prepareBoundaryBurst(t, x, buf);
    else
    {
        lineReuseBuffer(x, buf);
        tunnelPrevDownstreamPayload(t, x, payload(x, 'a'));
        if (boundary.interleaved)
            tunnelPrevDownstreamPayload(t, y, payload(y, 'b'));
        tunnelPrevDownstreamPayload(t, x, payload(x, 'c'));
    }
    if (! boundary.interleaved)
        tunnelPrevDownstreamPayload(t, y, payload(y, 'b'));
}

static void startRotation(void *userdata)
{
    line_t *x = userdata;
    tunnelNextUpstreamPayload(path[kA], x, payload(x, 'x'));
    if (tunnelInputBlocked(path[kA], x, false))
    {
        twfRequire(! lineRunnableEventCount(x) && twfWorkerRunnableCount(boundary.env) == 1,
                   "the parked line competed with the ready line");
        tunnelUnblockDownstreamPayload(path[kA], x);
    }
    twfRequire(twfWorkerRunnableCount(boundary.env) == 2, "a ready line was missing or queued twice");
    if (boundary.submitted)
        twfRequire(tunnelContinue(boundary.quiet, &boundary.independent, observeQuietLine, boundary.quiet),
                   "quiet decision refused during rotation");
    boundary.returned = true;
}

static void recordRotation(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    observeOwner();
    const char byte = consume(line, buf);
    twfRequire(t == path[kA] && line == (byte == 'b' ? boundary.quiet : boundary.carrier),
               "a rotated payload entered the wrong slot");
    if (boundary.submitted)
        twfRequire(pause_count == 1, "the quiet line did not get turn two");
}

static void caseReadyLineOrder(twf_worker_env_t *env)
{
    enum
    {
        kInterleaved,
        kGrouped,
        kReopened,
        kBusy
    };
    path[kA]->fnPauseD   = countPause;
    path[kA]->fnPayloadD = recordRotation;
    path[kB]->fnPayloadU = queueRotation;
    for (unsigned mode = kInterleaved; mode <= kBusy; ++mode)
    {
        twfSetCase("two ready lines rotate once per turn, including after a gate reopens");
        events      = (twf_trace_t) {0};
        pause_count = 0;
        boundary    = (boundary_trace_t) {.env = env, .interleaved = mode == kInterleaved};
        line_t *x = boundary.carrier = createLine(path[kA]);
        line_t *y = boundary.quiet = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], x);
        tunnelNextUpstreamInit(path[kA], y);
        if (mode == kReopened)
            tunnelBlockDownstreamPayload(path[kA], x);
        if (mode == kBusy)
            boundary.submitted = 3 * kTunnelDispatchQuantum + 1;
        wloopInvokeNormalCallback(env->loop, startRotation, x);
        if (mode == kBusy)
        {
            twfRequire(boundary.observed && pause_count == kTunnelDispatchQuantum - 1,
                       "quiet decision did not run within its independent allowance");
            // Every pass over the same backlog serves as much as all earlier ones.
            for (unsigned used = kTunnelDispatchQuantum - 1; used < boundary.submitted; used = 2 * used + 1)
            {
                twfRequire(pause_count == used && wloopDeferPending(&env->worker.dispatch.wake),
                           "the busy suffix lost its turn or its continuation");
                twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "could not resume the busy line");
            }
            twfRequire(pause_count == boundary.submitted, "rotation lost or repeated a busy event");
        }
        twfRequireEqualText(events.seq,
                            mode == kBusy       ? "b"
                            : mode == kReopened ? "bac"
                                                : "abc",
                            "rotation changed local order or skipped the quiet line");
        twfRequire(! wloopDeferPending(&env->worker.dispatch.wake), "idle rotation kept a continuation");
        closeHere(path[kA], x);
        closeHere(path[kA], y);
        checkDeath(x);
        checkDeath(y);
    }
    path[kA]->fnPayloadD = payloadDown;
}

static void queueArrivals(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < boundary.submitted; ++i)
        tunnelPrevDownstreamPause(t, line);
}

static void submitArrivals(wevent_t *event)
{
    discard event;
    tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'b'));
}

static void caseSustainedArrivals(twf_worker_env_t *env)
{
    twfSetCase("arrivals above one quantum per turn leave no growing backlog");
    enum
    {
        kArrivals = 3 * kTunnelDispatchQuantum,
        kTurns    = 32
    };
    boundary             = (boundary_trace_t) {.env = env, .submitted = kArrivals};
    pause_count          = 0;
    path[kA]->fnPauseD   = countPause;
    path[kB]->fnPayloadU = queueArrivals;
    line_t *line = boundary.carrier = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    unsigned emptied = 0;
    for (unsigned turn = 0; turn < kTurns; ++turn)
    {
        wevent_t event = {.cb = submitArrivals};
        twfRequire(wloopPostEvent(env->loop, &event) && wloopProcessEvents(env->loop, 0) >= 0,
                   "could not run an arrival turn");
        twfRequire(lineRunnableEventCount(line) <= 8 * (kArrivals + 1),
                   "service fell permanently behind a steady arrival rate");
        emptied += lineRunnableEventCount(line) == 0;
    }
    twfRequire(emptied, "a producer that waits for an empty queue never got its turn");
    for (unsigned i = 0; i < kTurns && lineRunnableEventCount(line); ++i)
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "could not drain the last arrivals");
    twfRequire(pause_count == kTurns * kArrivals && ! wloopDeferPending(&env->worker.dispatch.wake),
               "sustained arrivals lost an event or kept a continuation");
    closeHere(path[kA], line);
    checkDeath(line);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
}

static void caseCallbackQuanta(twf_worker_env_t *env)
{
    caseAbortBeforeRotation(env);
    caseReadyLineOrder(env);
    const unsigned totals[] = {
        kTunnelDispatchQuantum - 1, kTunnelDispatchQuantum, kTunnelDispatchQuantum + 1, 2 * kTunnelDispatchQuantum + 1};
    path[kA]->fnPauseD   = observeBoundaryPause;
    path[kB]->fnPayloadU = prepareBoundaryBurst;
    path[kB]->fnResumeU  = cascadeToChild;
    for (unsigned i = 0; i < ARRAY_SIZE(totals); ++i)
    {
        twfSetCase("wake exit, linked decisions, cascading feedback and one quantum per turn");
        events   = (twf_trace_t) {0};
        boundary = (boundary_trace_t) {.env = env, .submitted = totals[i] - 2};
        line_t *lines[3];
        for (size_t j = 0; j < ARRAY_SIZE(lines); ++j)
        {
            lines[j] = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], lines[j]);
        }
        boundary.carrier       = lines[0];
        boundary.child         = lines[1];
        boundary.quiet         = lines[2];
        wevent_t         first = {.cb = submitBurst}, last = {.cb = submitBurstSuffix};
        wloop_deferred_t fresh = {0};
        twfRequire(wloopDefer(env->loop, &fresh, observeNewRoot, &boundary) && wloopPostEvent(env->loop, &first) &&
                       wloopPostEvent(env->loop, &last),
                   "could not submit the real worker wake");
        for (unsigned n = 0; n < totals[i]; n += kTunnelDispatchQuantum)
        {
            twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "could not dispatch the worker wake");
            const unsigned expected = min(n + kTunnelDispatchQuantum, totals[i]);
            twfRequire(boundary.observed && boundary.delivered == expected &&
                           boundary.decisions == (expected == totals[i] ? 2U : 1U),
                       "a fresh root or a yield wake spent the wrong quantum");
        }
        twfRequire(! wloopDeferPending(&env->worker.dispatch.wake), "yield wake survived the last handoff");
        for (size_t j = 0; j < ARRAY_SIZE(lines); ++j)
        {
            twfRequire(twfLineRefCount(lines[j]) == 2, "delivery or decision retained the completed line");
            closeHere(path[kA], lines[j]);
            checkDeath(lines[j]);
        }
    }
    twfSetCase("control-only and nested cross-loop exits preserve the worker's service request");
    wloop_t *outer = wloopCreate(0, env->pool, 0);
    for (unsigned i = 0; i < 2; ++i)
    {
        boundary         = (boundary_trace_t) {.env = env, .submitted = 1};
        boundary.carrier = createLine(path[kA]);
        boundary.child   = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], boundary.carrier);
        tunnelNextUpstreamInit(path[kA], boundary.child);
        if (i == 0)
            wloopInvokeControlCallback(env->loop, burstInControl, env->loop);
        else
            wloopInvokeNormalCallback(outer, crossLoopRoot, outer);
        twfRequire(! boundary.delivered && wloopProcessEvents(outer, 0) >= 0 && ! boundary.delivered,
                   "control or standalone loop granted the worker a normal drain");
        boundary.returned = true;
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && boundary.delivered == 3,
                   "target loop failed to service its own queued work");
        closeHere(path[kA], boundary.carrier);
        closeHere(path[kA], boundary.child);
        checkDeath(boundary.carrier);
        checkDeath(boundary.child);
    }
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
    path[kB]->fnResumeU  = tunnelDefaultUpstreamResume;
    wloopDestroy(&outer);
}

static void recordFeedbackClose(wio_t *io)
{
    twfRequire(wioIsClosed(io) && ! wloopCurrentThreadInNormalCallback(boundary.env->loop),
               "close notification ran under normal authority");
    wioSetCallBackClose(io, NULL);
    ++boundary.notifications;
}

static void caseDetachedClose(twf_worker_env_t *env)
{
    twfSetCase("descriptor release alone does not block unrelated tunnel work");
    boundary = (boundary_trace_t) {.env = env, .quiet = createLine(path[kA])};
    tunnelNextUpstreamInit(path[kA], boundary.quiet);
    int pair[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair failed");
    wio_t *first  = wioGet(env->loop, pair[0]);
    wio_t *second = wioGet(env->loop, pair[1]);
    twfRequire(first && second, "could not adopt both sockets");
    wloopEnterOperation();
    wioClose(first);
    wioSetCallBackClose(second, recordFeedbackClose);
    wioSetCallBackClose(second, NULL);
    wioClose(second);
    twfRequire(! tunnelDispatchHasRunnableEntries(boundary.quiet) && tunnelDispatchCanStartBatch(boundary.quiet) &&
                   ! wioExists(env->loop, pair[0]) && ! wioExists(env->loop, pair[1]),
               "detached sockets blocked a quiet line or retained their slots");
    twfRequire(fcntl(pair[0], F_GETFD) == -1 && errno == EBADF && fcntl(pair[1], F_GETFD) == -1 && errno == EBADF,
               "detached close deferred descriptor release");
    wloopLeaveOperation(env->loop);
    twfRequire(! boundary.notifications, "detached close notified the old owner");
    closeHere(path[kA], boundary.quiet);
    checkDeath(boundary.quiet);
}

static void retireFeedbackSocket(void)
{
    int pair[2];
    twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "socketpair failed");
    wio_t *io = wioGet(boundary.env->loop, pair[0]);
    twfRequire(wioIsOpened(io), "could not adopt feedback socket");
    close(pair[1]);
    wioSetCallBackClose(io, recordFeedbackClose);
    const unsigned before = boundary.notifications;
    wioClose(io);
    twfRequire(boundary.notifications == before + 1 && ! tunnelDispatchHasRunnableEntries(boundary.quiet),
               "socket closure missed inline notification or blocked unrelated feedback");
}

static void deliverBusyPause(tunnel_t *t, line_t *line)
{
    observeOwner();
    twfRequire(t == path[kA] && line == boundary.carrier, "wrong busy receiver");
    ++boundary.delivered;
    if (boundary.feedback_case == kCloseDuringFifo && boundary.delivered % kTunnelDispatchQuantum == 0)
        retireFeedbackSocket();
}

static void countQuietDecision(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.quiet && tunnelDispatchCanStartBatch(boundary.quiet),
               "quiet decision could not start a batch");
    if (boundary.feedback_case == kCloseDuringFifo)
        twfRequire(boundary.notifications == 1 && boundary.delivered == kTunnelDispatchQuantum,
                   "inline close changed the FIFO quantum or delayed a quiet decision");
    if (boundary.feedback_case == kCloseDuringFeedback && boundary.decisions == 1)
        twfRequire(boundary.notifications == 1, "socket cleanup was delayed past the next decision");
    ++boundary.decisions;
    if (boundary.feedback_case == kCloseDuringFeedback && boundary.decisions == 1)
        retireFeedbackSocket();
}

static void submitFeedbackBurst(wevent_t *ev)
{
    tunnel_feedback_wait_t *items = weventGetUserdata(ev);
    if (boundary.submitted != 0)
        tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'b'));
    for (unsigned i = 0; i < boundary.requested_decisions; ++i)
        twfRequire(tunnelContinue(boundary.quiet, &items[i], countQuietDecision, boundary.quiet),
                   "quiet decision refused");
    boundary.returned = true;
}

static void caseFeedbackAcrossClose(twf_worker_env_t *env, feedback_case_t mode)
{
    const char *const cases[] = {
        [kCloseDuringFifo]     = "a quiet line can decide after inline close in a yielded FIFO",
        [kCloseDuringFeedback] = "socket cleanup leaves ready decisions and both budgets intact",
        [kFeedbackOnly]        = "exhausted feedback waits for the fairness wake",
    };
    twfSetCase(cases[mode]);

    // With two full budgets of decisions, the last extra one must wait for the third turn.
    tunnel_feedback_wait_t items[2 * kTunnelDispatchQuantum + 1] = {0};

    const unsigned quantum = kTunnelDispatchQuantum;
    const unsigned busy    = mode == kFeedbackOnly ? 0 : 3 * quantum + 1;
    const unsigned quiet   = mode == kCloseDuringFifo ? 1 : ARRAY_SIZE(items);
    events                 = (twf_trace_t) {0};
    boundary = (boundary_trace_t) {.env = env, .submitted = busy, .requested_decisions = quiet, .feedback_case = mode};
    path[kA]->fnPauseD   = deliverBusyPause;
    path[kB]->fnPayloadU = prepareBoundaryBurst;
    boundary.carrier     = createLine(path[kA]);
    boundary.quiet       = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], boundary.carrier);
    tunnelNextUpstreamInit(path[kA], boundary.quiet);

    wevent_t event = {.cb = submitFeedbackBurst, .userdata = items};
    twfRequire(wloopPostEvent(env->loop, &event), "could not post feedback burst");
    // A busy suffix gets more events per pass. Decisions keep their budget.
    for (unsigned n = 0, total = quantum; n < quiet || total / 2 < busy; n += quantum, total *= 2)
    {
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "failed to dispatch feedback burst");
        const unsigned delivered = min(total, busy);
        const unsigned decisions = min(n + quantum, quiet);
        const unsigned closes    = mode == kCloseDuringFifo ? delivered / quantum : (mode == kCloseDuringFeedback);
        twfRequire(boundary.notifications == closes, "wrong count of inline socket notifications");
        twfRequire(boundary.delivered == delivered && lineRunnableEventCount(boundary.carrier) == busy - delivered,
                   "inline close granted another FIFO quantum");
        twfRequire(lineRunnableEventCount(boundary.quiet) == 0, "quiet line acquired a backlog");
        twfRequireEqualU32(boundary.decisions, decisions, "wrong feedback count after the worker turn");
        twfRequire(wloopDeferPending(&env->worker.dispatch.wake) == (delivered < busy || decisions < quiet),
                   "wrong fairness wake after feedback");
    }
    closeHere(path[kA], boundary.carrier);
    closeHere(path[kA], boundary.quiet);
    checkDeath(boundary.carrier);
    checkDeath(boundary.quiet);
    path[kA]->fnPauseD   = recordPause;
    path[kB]->fnPayloadU = observeUp;
}

static void retireSocketOwner(wio_t *io)
{
    line_t   *line = wioGetContext(io);
    const int fd   = wioGetFD(io);
    twfRequire(line == boundary.carrier && fd == boundary.descriptors[0] && wioIsClosed(io) && ! wioIsOpened(io) &&
                   wioGet(boundary.env->loop, fd) == NULL && fcntl(fd, F_GETFD) != -1,
               "terminal owner lost its descriptor or allowed new work");
    twfRequire(! boundary.returned && ! boundary.notifications &&
                   ! wloopCurrentThreadInNormalCallback(boundary.env->loop),
               "terminal notification was late, repeated or inherited normal authority");
    ++boundary.notifications;
    twfRecord(&events, 'c');
    wioSetContext(io, NULL);
    twfRequire(! tunnelDispatchHasRunnableEntries(boundary.quiet) && ! tunnelDispatchCanStartBatch(boundary.quiet),
               "an active terminal callback confused traversal and per-line feedback");
    closeHere(path[kB], line);
}

static void observeSocketCleanup(wio_t *io)
{
    const int fd = wioGetFD(io);
    twfRequire(boundary.notifications == 1 && fd == boundary.descriptors[1] && wioIsClosed(io) &&
                   fcntl(fd, F_GETFD) != -1 && ! wloopCurrentThreadInNormalCallback(boundary.env->loop),
               "inline socket cleanup lost its descriptor or inherited normal authority");
    twfRequire(admission.entries == 1 && ! admission.settlements, "socket cleanup missed the receiving callback");
    ++boundary.notifications;
    twfRecord(&events, 's');
}

static void finalInput(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    observeOwner();
    twfRequire(boundary.notifications == 1 && fcntl(boundary.descriptors[0], F_GETFD) == -1 && errno == EBADF,
               "FIFO delivery preceded socket retirement");
    acceptInput(t, line, buf);
    wioClose(boundary.second);
    twfRequire(boundary.notifications == 2 && ! admission.settlements, "a queued payload delayed close notification");
}

static void requestTerminal(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(checkedInput(t, line, false, buf) == kTunnelPayloadQueued && admission.marker,
               "final payload was not admitted in order");
    twfRecord(&events, 't');
    wioClose(boundary.first);
    // The test owns an observation reference. B has retired and its reverse
    // Finish must wait behind the final payload already addressed to A.
    twfRequire(boundary.notifications == 1 && ! lineTunnelIsAttached(line, t) && ! admission.commits &&
                   line->backlog_count == 2 && lineRunnableEventCount(line) == 1 &&
                   tunnelDispatchHasRunnableEntries(line) && ! wioExists(boundary.env->loop, boundary.descriptors[0]),
               "terminal owner did not retire inline or drained the reverse queue early");
    boundary.returned = true;
}

static void requestTerminalInWake(wevent_t *ev)
{
    discard ev;
    tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'x'));
    twfRequire(boundary.notifications == 1 && ! admission.commits &&
                   wloopCurrentThreadInNormalCallback(boundary.env->loop),
               "direct traversal exit interrupted a wake or lost normal authority");
    twfRecord(&events, 'w');
}

static void observeSettledGrant(void *userdata)
{
    twfRequire(userdata == &boundary && boundary.notifications == 2 && admission.settlements == 1,
               "a subsequent root ran before the close requested during FIFO delivery");
    twfRecord(&events, 'd');
}

static void caseSocketAndFifo(twf_worker_env_t *env)
{
    path[kA]->fnPayloadD = finalInput;
    path[kB]->fnPayloadU = requestTerminal;
    for (unsigned wake = 0; wake < 2; ++wake)
    {
        twfSetCase("terminal owner retires inline and reverse Finish follows the earlier grant");
        events    = (twf_trace_t) {0};
        admission = (admission_trace_t) {0};
        boundary  = (boundary_trace_t) {.env = env, .carrier = createLine(path[kA])};
        tunnelNextUpstreamInit(path[kA], boundary.carrier);
        boundary.quiet = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], boundary.quiet);
        twfRequire(socketpair(AF_UNIX, SOCK_STREAM, 0, boundary.descriptors) == 0, "socketpair failed");
        boundary.first  = wioGet(env->loop, boundary.descriptors[0]);
        boundary.second = wioGet(env->loop, boundary.descriptors[1]);
        twfRequire(boundary.first && boundary.second, "missing socket owner");
        wioSetContext(boundary.first, boundary.carrier);
        wioSetCallBackClose(boundary.first, retireSocketOwner);
        wioSetCallBackClose(boundary.second, observeSocketCleanup);
        if (wake)
        {
            wloop_deferred_t fresh = {0};
            wevent_t         ev    = {.cb = requestTerminalInWake};
            twfRequire(wloopDefer(env->loop, &fresh, observeSettledGrant, &boundary) &&
                           wloopPostEvent(env->loop, &ev) && wloopProcessEvents(env->loop, 0) >= 0,
                       "socket/FIFO root failed");
        }
        else
            tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'x'));
        // C, D and E can finish inline, while A must receive x before Finish.
        twfRequireEqualText(events.seq, wake ? "tcCDEwxsAd" : "tcCDExsA", "final payload and Finish reordered");
        twfRequire(admission.delivered && admission.settlements == 1 && boundary.notifications == 2 &&
                       fcntl(boundary.descriptors[1], F_GETFD) == -1 && errno == EBADF,
                   "terminal descriptor release incomplete");
        checkDeath(boundary.carrier);
        closeHere(path[kA], boundary.quiet);
        checkDeath(boundary.quiet);
    }
    path[kA]->fnPayloadD = payloadDown;
    path[kB]->fnPayloadU = observeUp;
}

static void checkRestoredRoute(void *userdata)
{
    line_t *line = userdata;
    observeOwner();
    twfRequire(lineGetRoutingContext(line)->peer_source_port == 101, "decision inherited a temporary datagram route");
    ++boundary.decisions;
}

static void observeTemporaryRoute(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    twfRequire(t == path[kB] && lineGetRoutingContext(line)->peer_source_port == 202,
               "direct handoff lost its detached datagram route");
    lineReuseBuffer(line, buf);
    twfRequire(tunnelContinue(line, &boundary.reads, checkRestoredRoute, line), "route decision was refused");
    boundary.returned = true;
}

static void caseDirectRouteExit(twf_worker_env_t *env)
{
    twfSetCase("a direct routed handoff restores the line before running a feedback decision");
    events       = (twf_trace_t) {0};
    boundary     = (boundary_trace_t) {.env = env};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    lineGetRoutingContext(line)->peer_source_port = 101;
    routing_context_t snapshot                    = {.peer_source_port = 202};
    path[kB]->fnPayloadU                          = observeTemporaryRoute;
    lineDeliverPayloadSnapshot(line, tunnelNextUpstreamPayload, path[kA], payload(line, 'r'), &snapshot);
    twfRequire(boundary.decisions == 1 && snapshot.peer_source_port == 0 && twfLineRefCount(line) == 2,
               "direct handoff retained the decision or the detached route");
    path[kB]->fnPayloadU = observeUp;
    closeHere(path[kA], line);
    checkDeath(line);
}

static void registerShutdownDecisions(void *userdata)
{
    line_t *packet = userdata;
    twfRequire(tunnelAfterLinkedPayload(outer_line, packet, true, &boundary.inherited, rejectDecision, NULL) &&
                   tunnelContinue(outer_line, &boundary.reads, rejectDecision, NULL) &&
                   tunnelContinue(other_line, &boundary.independent, rejectDecision, NULL),
               "failed to park decisions for quiescence");
}

static void largeReturn(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    observeOwner();
    twfRequire(t == path[kA] && line == boundary.carrier && sbufGetLength(buf) == kTunnelPayloadHandoffBytes,
               "byte-limit case delivered the wrong handoff");
    lineReuseBuffer(line, buf);
    if (++boundary.delivered == 2)
        retireFeedbackSocket();
}

static void submitAfterByteLimit(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.carrier && boundary.delivered == 2 && boundary.notifications == 1 &&
                   ! boundary.decisions++ && ! events.len,
               "the byte limit or an inline terminal close delayed a decision");
    retireFeedbackSocket();
    // An independent writer on this busy line is still a new root. Its
    // target C is idle, but the older queued B.Pause must run first.
    tunnelNextUpstreamPayload(path[kB], boundary.carrier, payload(boundary.carrier, 'x'));
    twfRequire(! events.len && lineRunnableEventCount(boundary.carrier) == 2,
               "decision overtook a runnable control or renewed the byte allowance");
}

static void queueLargeReturns(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *out = bufferpoolGetBestFit(lineGetBufferPool(line), kTunnelPayloadHandoffBytes, 0);
        sbufSetLength(out, kTunnelPayloadHandoffBytes);
        tunnelPrevDownstreamPayload(t, line, out);
    }
    tunnelUpstreamPause(t, line);
    twfRequire(tunnelDecide(t, line, true, kTunnelDecisionReady, false, &boundary.reads, submitAfterByteLimit, line),
               "failed to arm a decision on a busy line");
}

static void caseDecisionAfterByteLimit(twf_worker_env_t *env)
{
    twfSetCase("two MiB, socket closes and a decision's new root on the same line");
    events = (twf_trace_t) {0};
    boundary =
        (boundary_trace_t) {.env = env, .carrier = createLine(path[kA]), .quiet = createLine(path[kA]), .submitted = 1};
    tunnelNextUpstreamInit(path[kA], boundary.carrier);
    tunnelNextUpstreamInit(path[kA], boundary.quiet);
    path[kA]->fnPayloadD = largeReturn;
    path[kB]->fnPayloadU = queueLargeReturns;
    path[kC]->fnPayloadU = respond;
    path[kB]->fnPauseU   = recordPause;
    wevent_t ev          = {.cb = submitFeedbackBurst};
    twfRequire(wloopPostEvent(env->loop, &ev) && wloopProcessEvents(env->loop, 0) >= 0 && boundary.decisions == 1 &&
                   boundary.notifications == 2 && ! events.len && wloopDeferPending(&env->worker.dispatch.wake),
               "a close or decision replenished the event budget");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "px", "the decision's write passed the notification");
    path[kA]->fnPayloadD = payloadDown;
    path[kB]->fnPayloadU = observeUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kB]->fnPauseU   = tunnelDefaultUpstreamPause;
    closeHere(path[kA], boundary.carrier);
    closeHere(path[kA], boundary.quiet);
    checkDeath(boundary.carrier);
    checkDeath(boundary.quiet);
}
