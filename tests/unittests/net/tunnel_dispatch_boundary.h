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
    bool                   returned, observed;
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
                   ! tunnelFeedbackPending(&boundary.inherited) && boundary.decisions++ == 0,
               "a dependent decision skipped the carrier or a cascading child response");
}

static void afterChildFeedback(void *userdata)
{
    observeOwner();
    twfRequire(userdata == boundary.child && boundary.decisions++ == 1, "initial read overtook inherited pressure");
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
    twfRequire(tunnelPayloadBatchShouldYield(boundary.carrier, true, boundary.submitted) &&
                   ! tunnelPayloadBatchShouldYield(boundary.carrier, true, boundary.submitted + 1),
               "queued controls did not yield at the caller's event limit");
    twfRequire(tunnelLinkedDeliveryPending(boundary.carrier, NULL, true) &&
                   tunnelLinkedDeliveryPending(boundary.carrier, boundary.child, true) &&
                   tunnelLinkedDeliveryPending(boundary.child, boundary.carrier, true),
               "linked delivery missed runnable feedback on the source or destination");
}

static void submitBurst(wevent_t *ev)
{
    wloop_t *loop = ev->loop;
    wloopInvokeControlCallback(loop, burstInControl, loop);
    twfRequire(wloopCurrentThreadInNormalCallback(loop) && ! boundary.delivered,
               "nested control return lost authority or drained a partial wake");
    twfRequire(tunnelAfterLinkedFeedback(
                   boundary.child, boundary.carrier, &boundary.inherited, afterCarrierFeedback, boundary.child) &&
                   tunnelAfterFeedback(boundary.child, &boundary.canceled, rejectDecision, NULL) &&
                   tunnelAfterFeedback(boundary.child, &boundary.reads, afterChildFeedback, boundary.child),
               "ordered feedback registration failed");
    twfRequire(tunnelAfterFeedback(boundary.child, &boundary.reads, afterChildFeedback, boundary.child) &&
                   ! tunnelAfterFeedback(boundary.child, &boundary.reads, rejectDecision, NULL),
               "feedback coalescing or conflict handling failed");
    twfRequire(
        tunnelAfterLinkedPayload(boundary.child, NULL, true, &boundary.reads, afterChildFeedback, boundary.child),
        "a missing destination did not reuse the ordered source decision");
    tunnelCancelFeedback(&boundary.canceled);
    tunnelCancelFeedback(&boundary.canceled);

    // Reuse the canceled follower as the first decision on another line.
    twfRequire(tunnelAfterLinkedFeedback(boundary.quiet, boundary.carrier, &boundary.canceled, rejectDecision, NULL) &&
                   tunnelAfterFeedback(boundary.quiet, &boundary.independent, observeQuietLine, boundary.quiet),
               "failed to queue an independent decision behind a linked wait");
}

static void submitBurstSuffix(wevent_t *ev)
{
    discard ev;
    // The successor must run at this exit even when the carrier yields.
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
        twfRequire(! boundary.decisions && wloopDeferPending(&boundary.env->worker.dispatch.wake),
                   "a decision passed an older yielded suffix");
        boundary.observed = false;
        twfRequire(tunnelAfterFeedback(boundary.quiet, &boundary.independent, observeQuietLine, boundary.quiet),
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

static void caseCallbackQuanta(twf_worker_env_t *env)
{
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
                           boundary.decisions == (expected == totals[i] ? 2U : 0U),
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
        twfRequire(tunnelAfterFeedback(boundary.quiet, &items[i], countQuietDecision, boundary.quiet),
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
    for (unsigned n = 0; n < max(busy, quiet); n += quantum)
    {
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "failed to dispatch feedback burst");
        // The first exit serves one quantum. The resumed turn finishes the rest.
        const unsigned delivered = n == 0 ? min(quantum, busy) : busy;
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

static void queueArrivals(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    lineReuseBuffer(line, buf);
    for (unsigned i = 0; i < boundary.submitted; ++i)
        tunnelPrevDownstreamPause(t, line);
}

static void submitArrivals(wevent_t *ev)
{
    discard ev;
    tunnelNextUpstreamPayload(path[kA], boundary.carrier, payload(boundary.carrier, 'b'));
}

static void caseSustainedArrivals(twf_worker_env_t *env)
{
    twfSetCase("arrivals above one quantum per turn leave no growing backlog");
    enum
    {
        kArrivals = 3 * kTunnelDispatchQuantum
    };
    events               = (twf_trace_t) {0};
    boundary             = (boundary_trace_t) {.env = env, .submitted = kArrivals};
    pause_count          = 0;
    path[kA]->fnPauseD   = countPause;
    path[kB]->fnPayloadU = queueArrivals;
    boundary.carrier     = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], boundary.carrier);
    for (unsigned turn = 0; turn < 32; ++turn)
    {
        wevent_t event = {.cb = submitArrivals};
        twfRequire(wloopPostEvent(env->loop, &event) && wloopProcessEvents(env->loop, 0) >= 0,
                   "could not run an arrival turn");
        twfRequire(lineRunnableEventCount(boundary.carrier) <= 2 * (kArrivals + 1),
                   "the drain fell permanently behind a steady arrival rate");
    }
    while (lineRunnableEventCount(boundary.carrier) != 0)
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0, "could not drain the last arrivals");
    twfRequire(pause_count == 32 * kArrivals, "sustained arrivals lost an event");
    closeHere(path[kA], boundary.carrier);
    checkDeath(boundary.carrier);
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
                   lineRunnableEventCount(line) == 2 && tunnelDispatchHasRunnableEntries(line) &&
                   ! wioExists(boundary.env->loop, boundary.descriptors[0]),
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
    twfRequire(tunnelAfterFeedback(line, &boundary.reads, checkRestoredRoute, line), "route decision was refused");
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
    twfRequire(tunnelAfterLinkedFeedback(outer_line, packet, &boundary.inherited, rejectDecision, NULL) &&
                   tunnelAfterFeedback(outer_line, &boundary.reads, rejectDecision, NULL) &&
                   tunnelAfterFeedback(other_line, &boundary.independent, rejectDecision, NULL),
               "failed to park decisions for quiescence");
}
