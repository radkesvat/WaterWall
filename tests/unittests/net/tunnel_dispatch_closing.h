#pragma once

// A single controlled monotonic clock drives both the worker table and
// the independent sample immediately before an operation enters WW.
#include "local_widle_table.h"
#include "loggers/network_logger.h"

static uint64_t clock_ms;
static bool     advance_clock_once;
static unsigned registrations;
static bool     refuse_entry;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    if (advance_clock_once)
    {
        advance_clock_once = false;
        return clock_ms++ * 1000U;
    }
    return clock_ms ? clock_ms * 1000U : __real_getHRTimeUs();
}

local_idle_item_t *__real_localidletableCreateItem(local_idle_table_t *, hash_t, void *, LocalIdleExpireCallBack,
                                                   uint64_t);
local_idle_item_t *__wrap_localidletableCreateItem(local_idle_table_t *, hash_t, void *, LocalIdleExpireCallBack,
                                                   uint64_t);
local_idle_item_t *__wrap_localidletableCreateItem(local_idle_table_t *table, hash_t key, void *userdata,
                                                   LocalIdleExpireCallBack cb, uint64_t age_ms)
{
    ++registrations;
    if (refuse_entry)
        return NULL;
    return __real_localidletableCreateItem(table, key, userdata, cb, age_ms);
}

static void expireIdle(twf_worker_env_t *env)
{
    wloopUpdateTime(env->loop);
    localidletableTestRunExpiry(env->worker.dispatch.closing);
}

static void recordReaderLoss(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelNotified(t, line, false, kNotifyReaderGone | kNotifyOutputSealed) &&
                   ! tunnelNotified(t, line, true, kNotifyOutputSealed),
               "wrong reader departure");
    twfRecord(&events, 's');
}

static void caseOutputSealed(void)
{
    twfSetCase("a parked Finish wakes only the writer whose reader has left");
    events       = (twf_trace_t) {0};
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    path[kC]->onProtocolProgress = recordReaderLoss;
    twfRequire(tunnelNotifyOutputSealed(path[kC], line, false, false) &&
                   tunnelNotifyOutputSealed(path[kC], line, true, false),
               "could not watch the two output edges");
    tunnelHoldUpstreamInput(path[kC], line);
    tunnelNextUpstreamPayload(path[kB], line, payload(line, 'x'));
    twfRequire(! events.len && tunnelNotifyPending(path[kC], line, false, kNotifyOutputSealed | kNotifyReaderGone),
               "a temporary block woke the reader close decision");
    closeHere(path[kA], line);
    twfRequireEqualText(events.seq, "Bs", "writer did not wake before the parked Finish");
    twfRequire(! tunnelNotifyPending(path[kC], line, false, kNotifyOutputSealed | kNotifyReaderGone) &&
                   tunnelNotifyPending(path[kC], line, true, kNotifyOutputSealed),
               "wrong output edge woke");
    tunnelReleaseUpstreamInput(path[kC], line);
    twfRequireEqualText(events.seq, "BsxCDE", "close wake repeated or overtook admitted input");
    twfRequire(! tunnelNotifyPending(path[kC], line, true, kNotifyOutputSealed),
               "retirement left the opposite decision armed");
    checkDeath(line);

    twfSetCase("a live protocol can consume a reply until it becomes transparent");
    events = (twf_trace_t) {0};
    line   = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    tunnelHoldDownstreamInput(path[kA], line);
    tunnelPrevDownstreamPayload(path[kC], line, payload(line, 'x'));
    twfRequire(tunnelNeighborPayloadBlocked(path[kB], line, false), "a live reader's gate did not block the writer");
    tunnelCloseAfterInput(path[kA], line, false);
    twfRequire(! tunnelNeighborPayloadBlocked(path[kB], line, false) && tunnelInputGated(path[kA], line, false) &&
                   tunnelReceiverPayloadPending(path[kA], line, false),
               "a sealed edge still blocked new work or discarded the earlier write");
    twfRequire(tunnelOutputSealed(path[kB], line, false) && ! tunnelStreamReaderGone(path[kC], line, false) &&
                   tunnelNotifyReaderGone(path[kC], line, false, false) && ! events.len,
               "a remote close skipped an active protocol");
    // B is still active and A is still attached to drain x. Only the edge has closed.
    const size_t   pending  = line->backlog_count;
    const unsigned recycled = twfRecycleCount();
    wloopEnterOperation();
    tunnelPrevDownstreamPayload(path[kB], line, payload(line, 'y'));
    tunnelPrevDownstreamEst(path[kB], line);
    twfRequire(! events.len && line->backlog_count == pending && twfRecycleCount() == recycled + 1,
               "fresh traffic entered or queued at a sealed edge or retained its payload");
    wloopLeaveOperation(getCurrentWorkerLoop());
    makeTransparent(path[kB], line);
    twfRequire(tunnelStreamReaderGone(path[kC], line, false) && ! tunnelOutputSealed(path[kC], line, false) &&
                   ! tunnelNeighborPayloadBlocked(path[kC], line, false) &&
                   ! tunnelNotifyPending(path[kC], line, false, kNotifyOutputSealed | kNotifyReaderGone),
               "a transparent relay hid the departed reader or sealed an open edge");
    twfRequireEqualText(events.seq, "s", "reader departure did not wake the writer exactly once");
    tunnelReleaseDownstreamInput(path[kA], line);
    twfRequireEqualText(events.seq, "sxACDE", "reader departure canceled earlier accepted input");
    checkDeath(line);
}

static line_t *startClosing(unsigned gate)
{
    line_t *l = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], l);
    twfRequire(! l->close_item && ! l->close_deadline_ms, "active line had a closing deadline");
    tunnelHoldUpstreamInput(path[gate], l);
    tunnelNextUpstreamPayload(path[gate - 1], l, payload(l, 'x'));
    twfRequire(! tunnelOutputSealed(path[gate], l, false), "a blocked input sealed the reply edge");
    closeHere(path[kA], l);
    checkRetired(path[kA], l);
    twfRequire(tunnelOutputSealed(path[gate], l, false) && ! tunnelOutputSealed(path[gate], l, true),
               "parked Finish must seal only the return path");
    twfRequire(l->backlog_count == 2 && ! lineRunnableEventCount(l) && l->close_item && twfLineRefCount(l) == 4 &&
                   l->close_deadline_ms == clock_ms + GSTATE.line_close_timeout_ms &&
                   l->close_deadline_ms == localidletableTestGetDeadline(l->close_item) &&
                   localidletableGetIdleItemByHash(l->close_item->table, (hash_t) (uintptr_t) l) == l->close_item,
               "parked Finish lost its first absolute deadline, registration or creator");
    return l;
}

static delivery_result_t commitAcrossDeadline(void *context)
{
    const delivery_result_t result = commitInput(context);
    ++clock_ms; // Time passes during the grant, before the receiver enters.
    return result;
}

static input_result_t acceptAcrossDeadline(tunnel_t *t, line_t *line, input_t *input)
{
    twfRequire(clock_ms == line->close_deadline_ms && ! line->aborting, "expiry revoked an accepted handoff");
    discard acceptInput(t, line, input);
    twfRequire(tunnelSubmitPayload(t, line, true, payload(line, 'y'), NULL, NULL) == kTunnelPayloadRefused &&
                   line->aborting,
               "a nested send reused its caller's admission after expiry");
    return kInputReady;
}

static void caseClosingClock(twf_worker_env_t *env)
{
    twfSetCase("a parked close keeps its original deadline across hops, traffic and worker turns");
    uint32_t previous            = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 5000;
    clock_ms                     = __real_getHRTimeUs() / 1000U + 1;
    registrations                = 0;
    events = abort_order         = (twf_trace_t) {0};
    line_t             *first    = startClosing(kC);
    local_idle_item_t  *item     = first->close_item;
    local_idle_table_t *table    = env->worker.dispatch.closing;
    const uint64_t      deadline = first->close_deadline_ms;
    clock_ms += 10;
    line_t *second = startClosing(kD);
    twfRequire(localidletableGetItemCount(table) == 2 && registrations == 2 &&
                   second->close_deadline_ms == deadline + 10,
               "two lines shared their closing clock");
    clock_ms = deadline - 1;
    tunnelHoldUpstreamInput(path[kD], first);
    tunnelReleaseUpstreamInput(path[kC], first);
    tunnelPrevDownstreamEst(path[kE], first);
    twfRequire(first->close_item == item && first->close_deadline_ms == deadline && registrations == 2 &&
                   first->backlog_count == 2 && ! lineRunnableEventCount(first),
               "later Finish or Est renewed the deadline");
    twfRequireEqualText(events.seq, "BBCC", "Finish passed a gate or missed a released slot");
    expireIdle(env);
    twfRequire(! first->aborting && first->close_item == item, "expiry cut off the last millisecond");
    twfRequire(tunnelOutputOpen(path[kD], first, true), "readiness closed early");
    ++clock_ms;
    twfRequire(! tunnelOutputOpen(path[kD], first, true) && ! tunnelOutputSealed(path[kD], first, true) &&
                   ! first->aborting && first->close_item == item,
               "a readiness check mutated the expired line before the owner could process it");
    expireIdle(env);
    twfRequire(first->aborting && ! lineIsAlive(first) && ! first->close_item && ! first->close_deadline_ms &&
                   ! second->aborting && localidletableGetItemCount(table) == 1 && ! first->default_budget.used.charge,
               "sweep failed to reclaim an idle closing line or expired its sibling");
    twfRequireEqualText(abort_order.seq, "DE", "sweep missed a live borrower");
    twfRequireEqualText(events.seq, "BBCC", "expired upload reached the service");
    twfReleaseObservedLine(first);
    line_t *reuse = createLine(path[kA]);
#if BYPASS_GENERIC_POOL != 1
    twfRequire(reuse == first, "deadline case did not exercise pool reuse");
#endif
    twfRequire(! reuse->close_item && ! reuse->close_deadline_ms && ! reuse->aborting, "stale deadline after checkout");
    tunnelReleaseUpstreamInput(path[kD], second);
    twfRequireEqualText(events.seq, "BBCCxDE", "second line lost its upload before the later deadline");
    twfRequire(! second->close_item && ! localidletableGetItemCount(table), "early completion left a table entry");
    checkDeath(second);
    clock_ms += 11;
    expireIdle(env);
    twfRequire(lineCanStartWork(reuse, path[kA]), "a stale expiration reached the new connection");
    closeHere(path[kA], reuse);
    checkDeath(reuse);

    twfSetCase("a fresh admission check beats the maintenance sweep even for a one millisecond close");
    GSTATE.line_close_timeout_ms = 1;
    events = abort_order = (twf_trace_t) {0};
    first                = startClosing(kC);
    ++clock_ms; // Keep the worker's cached clock deliberately stale.
    admission = (admission_trace_t) {0};
    twfRequire(wloopNowMonotonicMS(env->loop) < clock_ms &&
                   checkedInput(path[kD], first, false, payload(first, '!')) == kTunnelPayloadRefused &&
                   ! admission.commits && ! admission.delivered && admission.settlements == 1 && ! first->close_item &&
                   ! localidletableGetItemCount(table),
               "expired admission entered a handler or retained its grant");
    twfRequireEqualText(abort_order.seq, "CDE", "expired admission left work behind");
    expireIdle(env);
    checkDeath(first);

    twfSetCase("a successful grant enters its receiver even when the next handoff is too late");
    events = abort_order                  = (twf_trace_t) {0};
    admission                             = (admission_trace_t) {0};
    first                                 = startClosing(kC);
    path[kD]->fnPayloadU                  = acceptAcrossDeadline;
    const tunnel_payload_delivery_t grant = {
        .context = &admission, .commit = commitAcrossDeadline, .settle = settleInput};
    twfRequire(tunnelSubmitPayload(path[kC], first, true, payload(first, 'x'), &admission.marker, &grant) ==
                       kTunnelPayloadInline &&
                   admission.delivered && admission.entries == 1 && admission.settlements == 1,
               "a later Abort canceled or repeated an earlier handoff");
    path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;
    twfRequireEqualText(abort_order.seq, "CDE", "nested expiry left a closing participant behind");
    checkDeath(first);

    twfSetCase("maximum override and registration refusal");
    GSTATE.line_close_timeout_ms = UINT32_MAX;
    events = abort_order = (twf_trace_t) {0};
    first                = startClosing(kC);
    twfRequire(first->close_deadline_ms > UINT32_MAX, "maximum override wrapped");
    tunnelFailLine(path[kC], first);
    checkDeath(first);
    events = abort_order = (twf_trace_t) {0};
    first                = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], first);
    refuse_entry = true;
    closeHere(path[kA], first);
    refuse_entry = false;
    twfRequire(first->aborting && ! localidletableGetItemCount(table) && ! events.len,
               "registration refusal permitted an unbounded or graceful close");
    twfRequireEqualText(abort_order.seq, "BCDEA", "failed registration leaked the initiating owner");
    checkDeath(first);
    GSTATE.line_close_timeout_ms = previous;
    clock_ms                     = 0;
    wloopUpdateTime(env->loop);
}

static struct
{
    tunnel_t              *owner;
    line_t                *line;
    tunnel_drain_t         wake;
    unsigned               finishes, wakes, settlements;
    bool                   success;
    uint64_t               submitted;
} drain;

static void deferInput(tunnel_t *t, line_t *line)
{
    twfRequire(t == drain.owner && line == drain.line && ! drain.finishes++,
               "duplicate deferred Finish or wrong recipient");
    twfRequire(tunnelFinishTimeMS(t, line) == drain.submitted && ! lineCanStartWork(line, t) &&
                   ! tunnelCanSend(t, line, false),
               "late Finish changed its submission time or reopened its source");
    finishUp(t, line);
    tunnelDeferFinish(t, line);
}

static void drainSettled(void *ctx, bool success)
{
    twfRequire(ctx == &drain && ! drain.settlements++, "linked terminal settlement repeated");
    drain.success = success;
}

static void finishDrain(void *ctx)
{
    twfRequire(ctx == &drain && ! drain.wakes++ && tunnelFinishIsDeferred(drain.owner, drain.line) &&
                   ! lineCanStartWork(drain.line, drain.owner),
               "late or independent drain wake");
    if (drain.owner != path[kE])
    {
        twfRequire(tunnelCanSend(drain.owner, drain.line, true), "drain lost its open side");
        tunnelNextUpstreamPayload(drain.owner, drain.line, payload(drain.line, 'z'));
    }
    tunnelCompleteFinish(drain.owner, drain.line);
}

static void progressDrain(tunnel_t *t, line_t *line)
{
    twfRequire(t == drain.owner && line == drain.line && tunnelNotified(t, line, true, kNotifyTurn),
               "unexpected close notification");
    finishDrain(&drain);
}

static void driveDeferred(void *ctx)
{
    line_t *line = ctx;
    twfRequire(tunnelRequestTurn(drain.owner, line, true, false), "failed to arm a stale decision");
    closeHere(path[kA], line);
    twfRequire(! tunnelNotifyPending(drain.owner, line, true, kNotifyTurn), "deferred slot admitted an unrelated wake");
}

static line_t *beginDeferred(unsigned index)
{
    events = abort_order = (twf_trace_t) {0};
    line_t *line         = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    memoryZero(&drain, sizeof(drain));
    drain.line      = line;
    drain.owner     = path[index];
    drain.owner->onProtocolProgress = rejectProgress;
    drain.submitted = clock_ms;
    twfRequire(tunnelRetainDrain(drain.owner, line, &drain.wake) && tunnelRetainDrain(drain.owner, line, &drain.wake) &&
                   tunnelFinishDelivery(path[kA], line, true, drainSettled, &drain),
               "did not retain the specific wake and linked handoff");
    drain.owner->fnFinishU = deferInput;
    wloopInvokeNormalCallback(getWorkerLoop(0), driveDeferred, line);
    drain.owner->fnFinishU = finishUp;
    twfRequire(drain.finishes == 1 && ! drain.settlements && lineIsAlive(line) && line->close_item &&
                   ! line->backlog_count && ! lineRunnableEventCount(line) && ! lineCanStartWork(line, drain.owner) &&
                   tunnelFinishIsDeferred(drain.owner, line) && ! tunnelRequestTurn(drain.owner, line, true, false),
               "deferral completed early, spun or revived independent admission");
    return line;
}

static void caseDeferredFinish(twf_worker_env_t *env)
{
    clock_ms = __real_getHRTimeUs() / 1000U + 1;
    twfSetCase("a previously retained wake delivers final output after Finish and never reopens admission");
    line_t *line = beginDeferred(kC);
    tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'q')); // Obsolete at the sealed B-C edge.
    // The vanished consumer cannot reopen this input. Completion must
    // still deliver z and cancel the reverse grant without waiting for it.
    admission = (admission_trace_t) {0};
    tunnelHoldDownstreamInput(path[kC], line);
    twfRequire(checkedInput(path[kD], line, false, payload(line, 'x')) == kTunnelPayloadQueued,
               "reverse reply did not park at the deferred receiver");
    twfRequire(tunnelRunDrain(&drain.wake, finishDrain, &drain) &&
                   ! tunnelRunDrain(&drain.wake, rejectDecision, NULL) && drain.settlements == 1 && drain.success &&
                   ! line->close_item && ! admission.commits && ! admission.delivered && admission.settlements == 1,
               "lost drain wake or failed to cancel obsolete input");
    twfRequireEqualText(events.seq, "BCzDE", "the final output passed Finish or traveled toward the source");
    checkDeath(line);
    twfSetCase("a deferred transport holds terminal settlement");
    line = beginDeferred(kE);
    twfRequire(tunnelRunDrain(&drain.wake, finishDrain, &drain) && drain.success && drain.settlements == 1,
               "the terminal obligation was not completed");
    checkDeath(line);
    twfSetCase("a transport can terminate before the configured end of its chain");
    // Like a split transport, C owns a separate line for its service.
    // D exists in the chain, but has never joined this line.
    path[kC]->fnInitU = attach;
    line              = beginDeferred(kC);
    path[kC]->fnInitU = initUp;
    checkFresh(path[kD], line);
    tunnelCompleteFinish(path[kC], line);
    twfRequire(drain.success && drain.settlements == 1 && ! drain.wake.line,
               "a fresh configured successor turned a completed delivery into cancellation");
    twfRequireEqualText(events.seq, "BC", "Finish entered an uninitialized service");
    checkDeath(line);
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        twfSetCase("Abort, peer loss and deadline revoke an outstanding drain");
        line = beginDeferred(kC);
        if (! mode)
            tunnelFailLine(path[kB], line); // A retired submitter can still own the failed delivery.
        else if (mode == 1)
            closeHere(path[kD], line);
        else
            clock_ms = line->close_deadline_ms;
        twfRequire(! tunnelRunDrain(&drain.wake, rejectDecision, NULL) && ! drain.wakes && ! drain.success &&
                       drain.settlements == 1 && ! line->close_item &&
                       ! localidletableGetItemCount(env->worker.dispatch.closing),
                   "a canceled close ran a retained callback or settled as success");
        twfRequire(! lineIsAlive(line) && line->aborting == (mode != 1),
                   "loss failed to terminate the bounded obligation");
        checkDeath(line);
    }
    clock_ms = 0;
    wloopUpdateTime(env->loop);
}

static void checkCanceledDrain(line_t *line)
{
    tunnel_t *owner = drain.owner;
    twfRequire(lineTunnelIsAttached(line, owner) && ! tunnelCanSend(owner, line, true) &&
                   ! tunnelCanSend(owner, line, false),
               "expected both edges sealed before cleanup");
    twfRequire(! tunnelRunDrain(&drain.wake, rejectDecision, NULL) && ! drain.wake.line,
               "a saved drain token survived peer loss");
    tunnel_drain_t         fresh = {0};
    twfRequire(! tunnelRetainDrain(owner, line, &fresh) && ! tunnelRunDrain(&fresh, rejectDecision, NULL) &&
                   ! tunnelRequestTurn(owner, line, true, true) &&
                   ! tunnelNotifyPending(owner, line, true, kNotifyTurn),
               "a canceled drain accepted a new callback");
}

static void caseDrainPeerLoss(twf_worker_env_t *env)
{
    clock_ms = __real_getHRTimeUs() / 1000U + 1;
    twfSetCase("a drain decision can deliver final output to a connected peer");
    line_t *line = beginDeferred(kC);
    path[kC]->onProtocolProgress = progressDrain;
    twfRequire(tunnelRequestTurn(path[kC], line, true, true) && drain.wakes == 1 && drain.success &&
                   drain.settlements == 1 && ! drain.wake.line,
               "the open C-D edge lost its drain");
    twfRequireEqualText(events.seq, "BCzDE", "drain decision lost the final byte or repeated Finish");
    checkDeath(line);

    twfSetCase("losing the remaining peer revokes drain entry before cleanup");
    line = beginDeferred(kC);
    markCleanup(path[kC], line);
    // Spend the worker's event allowance at E, leaving one eligible byte.
    // Ready decisions can now run before the close action that retires C.
    tunnelHoldUpstreamInput(path[kE], line);
    for (unsigned i = 0; i <= kTunnelDispatchQuantum; ++i)
        tunnelNextUpstreamPayload(path[kD], line, payload(line, 'x'));
    tunnelReleaseUpstreamInput(path[kE], line);
    twfRequire(lineQueuedPayloadCount(line, true) == 1 && wloopDeferPending(&env->worker.dispatch.wake),
               "the last byte did not span a worker turn");
    events = (twf_trace_t) {0};
    wloopEnterOperation();
    tunnel_wake_t wake = {0};
    twfRequire(tunnelDefer(path[kC], line, &wake, kTunnelWakeDrain, rejectDecision, NULL),
               "the open C-D edge lost its deferred drain");
    twfRequire(tunnelRequestTurn(path[kC], line, true, true), "the open C-D edge lost its drain decision");
    closeHere(path[kD], line);
    checkCanceledDrain(line);
    twfRequire(! tunnelWakePending(&wake) &&
                   ! tunnelDefer(path[kC], line, &wake, kTunnelWakeDrain, rejectDecision, NULL),
               "peer loss kept or readmitted a deferred drain before cleanup");
    wloopLeaveOperation(env->loop);
    twfRequire(! tunnelNotifyPending(drain.owner, line, true, kNotifyTurn) && lineTunnelIsAttached(line, path[kC]) &&
                   ! events.len,
               "the canceled decision waited for cleanup or the worker resumed early");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "kxE", "peer loss repeated cleanup or skipped the older delivery");
    twfRequire(! line->aborting && ! drain.success && drain.settlements == 1 && ! line->close_item,
               "peer loss did not cancel the original Finish once");
    checkDeath(line);
    clock_ms = 0;
    wloopUpdateTime(env->loop);
}

static void completeBeforeInit(void *ctx)
{
    tunnelCompleteFinish(path[kB], ctx);
}

static void finishAfterInit(tunnel_t *t, line_t *line)
{
    twfRequire(admission.delivered && ! drain.settlements, "terminal handoff did not follow x and precede settlement");
    finishUp(t, line);
}

/* B has submitted C.Init and x across a yield. Both the first side's Finish
 * and completion toward the other side can be requested before C runs. */
static void casePendingInitCompletion(twf_worker_env_t *env)
{
    path[kC]->fnInitU    = recordDeferredInit;
    path[kC]->fnPayloadU = acceptInput;
    path[kC]->fnFinishU  = finishAfterInit;
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned mode = 0; mode < 4; ++mode)
        {
            const bool callback = (mode & 1U) != 0, cancel = mode >= 2;
            twfSetCase(callback ? "retained drain completes before the next Init"
                                : "out-of-frame completion before the next Init");
            events = abort_order = (twf_trace_t) {0};
            admission            = (admission_trace_t) {0};
            memoryZero(&drain, sizeof(drain));
            line_t   *line = createBackloggedLine(env);
            tunnel_t *b    = path[kB];
            tunnelNextUpstreamInit(b, line);
            twfRequire(line->pending_init == path[kC] &&
                           checkedInput(b, line, true, payload(line, 'x')) == kTunnelPayloadQueued &&
                           tunnelFinishDelivery(b, line, true, drainSettled, &drain),
                       "missing queued Init, checked payload or terminal observer");
            // x fills the rebound Payload budget. Init and Finish use the
            // control allowance. Completion itself needs no new record.
            buffer_budget_t budget;
            bufferbudgetInit(&budget, (buffer_budget_cost_t) {SIZE_MAX, lineQueuedCost(line, true).charge});
            if (! up)
                twfRequire(lineTryRebindBudget(b, line, true, &budget, SIZE_MAX), "exact-fit transfer failed");
            b->onProtocolProgress = rejectProgress;
            tunnelCloseSide(b, line, up);
            tunnel_drain_t completion = {0};
            twfRequire(tunnelFinishIsDeferred(b, line) && tunnelRetainDrain(b, line, &drain.wake) &&
                           tunnelNotifyDelivery(b, line, true, true),
                       "one-sided close lost the drain");
            const size_t ready = lineRunnableEventCount(line);
            if (callback)
                twfRequire(tunnelRetainDrain(b, line, &completion) &&
                               tunnelRunDrain(&completion, completeBeforeInit, line),
                           "retained completion did not run");
            else
                tunnelCompleteFinish(b, line);

            checkProtectedState(b, line);
            checkFresh(path[kC], line);
            twfRequire(! tunnelFinishIsDeferred(b, line) && ! drain.settlements && ! admission.settlements &&
                           lineRunnableEventCount(line) == ready &&
                           ! tunnelNotifyPending(b, line, true, kNotifyDelivery) &&
                           ! tunnelRunDrain(&drain.wake, rejectDecision, NULL) &&
                           ! tunnelRetainDrain(b, line, &drain.wake) && ! tunnelRequestTurn(b, line, true, true),
                       "completion ran ahead of Init, polled or left drain admission open");
            if (cancel)
                tunnelFailLine(path[kA], line);
            discard wloopProcessEvents(env->loop, 0);
            // A gets its last queued Est first. The side B sealed first gets Finish first.
            twfRequireEqualText(events.seq, cancel ? "" : up ? "eixCA" : "eixAC", "Init, x or Finish lost its order");
            twfRequireEqualText(abort_order.seq, cancel ? "BA" : "", "Abort entered C or missed a participant");
            twfRequire(admission.commits == (unsigned) ! cancel && admission.delivered == ! cancel &&
                           admission.settlements == 1 && drain.settlements == 1 && drain.success == ! cancel &&
                           ! line->close_item && ! line->default_budget.used.charge &&
                           ! wloopDeferPending(&env->worker.dispatch.wake),
                       "early completion lost settlement or retained queued work");
            checkDeath(line);
            bufferbudgetAssertEmpty(&budget);
        }
    }
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnFinishU  = finishUp;
}

static void declineAtInit(tunnel_t *t, line_t *line)
{
    recordDeferredInit(t, line);
    tunnelCloseSide(t, line, false);
    tunnelCompleteFinish(t, line);
}

static void caseFinishObservation(twf_worker_env_t *env)
{
    // A's Finish is already runnable when B attempts to start C. It can
    // complete at B, but cannot satisfy an observation of the later B-C leg.
    for (unsigned source = kA; source <= kB; ++source)
    {
        twfSetCase("observe the exact Finish that won the race with a later independent Init");
        events    = (twf_trace_t) {0};
        admission = (admission_trace_t) {0};
        memoryZero(&drain, sizeof(drain));
        line_t *line = createBackloggedLine(env);
        tunnelDownstreamEst(path[kB], line); // Keep earlier work at B ahead of its Finish.
        if (source == kA)
            twfRequire(tunnelFinishDelivery(path[kA], line, true, drainSettled, &drain), "missing A-B observer");
        closeHere(path[kA], line);
        tunnelNextUpstreamInit(path[kB], line);
        twfRequire(checkedInput(path[kB], line, true, payload(line, 'x')) == kTunnelPayloadQueued,
                   "late write did not queue behind its Init");
        if (source == kB)
            twfRequire(tunnelFinishDelivery(path[kB], line, true, drainSettled, &drain), "missing B-C observer");
        discard wloopProcessEvents(env->loop, 0);
        checkFresh(path[kC], line);
        twfRequireEqualText(events.seq, "B", "a late Init displaced an earlier Finish");
        twfRequire(! admission.commits && admission.settlements == 1 && ! admission.delivered &&
                       drain.settlements == 1 && drain.success == (source == kA),
                   "earlier Finish settled the wrong handoff");
        checkDeath(line);
    }

    twfSetCase("an independent close during Init cannot acknowledge the sender's pending Finish");
    events    = (twf_trace_t) {0};
    admission = (admission_trace_t) {0};
    memoryZero(&drain, sizeof(drain));
    path[kC]->fnInitU = declineAtInit;
    line_t *line      = createBackloggedLine(env);
    tunnelNextUpstreamInit(path[kB], line);
    twfRequire(checkedInput(path[kB], line, true, payload(line, 'x')) == kTunnelPayloadQueued &&
                   tunnelFinishDelivery(path[kB], line, true, drainSettled, &drain),
               "pending handoff was not accepted");
    tunnelCloseSide(path[kB], line, false);
    tunnelCompleteFinish(path[kB], line);
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "eiA", "declined Init did not close the selected path");
    twfRequire(! admission.commits && admission.settlements == 1 && ! admission.delivered && drain.settlements == 1 &&
                   ! drain.success,
               "independent close satisfied a canceled handoff");
    checkDeath(line);

    twfSetCase("an unrelated A-B close cannot cancel the observed B-C Finish draining at C");
    clock_ms = __real_getHRTimeUs() / 1000U + 1;
    events   = (twf_trace_t) {0};
    memoryZero(&drain, sizeof(drain));
    path[kC]->fnInitU   = attach;
    path[kC]->fnFinishU = deferInput;
    line                = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    drain.owner     = path[kC];
    drain.line      = line;
    drain.submitted = clock_ms;
    twfRequire(tunnelFinishDelivery(path[kB], line, true, drainSettled, &drain), "missing observed B-C Finish");
    tunnelCloseSide(path[kB], line, true);
    closeHere(path[kA], line);
    twfRequire(tunnelFinishIsDeferred(path[kC], line) && ! drain.settlements, "unrelated Finish canceled C's drain");
    tunnelCompleteFinish(path[kC], line);
    twfRequire(drain.settlements == 1 && drain.success, "C's delivered Finish lost its observer");
    checkDeath(line);
    path[kC]->fnFinishU = finishUp;

    twfSetCase("cancel an undelivered B-C Finish while B still owes its independent drain toward A");
    path[kC]->fnPayloadU = acceptInput;
    for (unsigned retire = 0; retire < 2; ++retire)
    {
        events    = (twf_trace_t) {0};
        admission = (admission_trace_t) {0};
        memoryZero(&drain, sizeof(drain));
        line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        tunnelHoldUpstreamInput(path[kC], line);
        twfRequire(checkedInput(path[kB], line, true, payload(line, 'x')) == kTunnelPayloadQueued &&
                       tunnelFinishDelivery(path[kB], line, true, drainSettled, &drain),
                   "missing pending write or terminal observer");
        tunnelCloseSide(path[kB], line, true);
        twfRequire(! drain.settlements && line->backlog_count == 2, "Finish did not park behind x");
        if (retire)
            closeHere(path[kC], line);
        else
        {
            tunnelCloseSide(path[kC], line, false);
            tunnelReleaseUpstreamInput(path[kC], line);
        }
        twfRequire(tunnelFinishIsDeferred(path[kB], line) && drain.settlements == 1 && ! drain.success &&
                       admission.settlements == 1 && admission.delivered == ! retire,
                   "discarded Finish held its observer until an unrelated drain or reported success");
        if (! retire)
            tunnelCompleteFinish(path[kC], line);
        tunnelCompleteFinish(path[kB], line);
        checkDeath(line);
    }
    path[kC]->fnInitU    = initUp;
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("cancel A's observed Finish when C retires while D still drains toward E");
    line = beginDeferred(kC);
    tunnelCloseSide(path[kD], line, false);
    checkRetired(path[kC], line);
    twfRequire(! drain.wake.line && drain.settlements == 1 && ! drain.success && tunnelFinishIsDeferred(path[kD], line),
               "C's canceled Finish waited for D or reported success");

    drain.owner = path[kD];
    path[kD]->onProtocolProgress = progressDrain;
    twfRequire(tunnelRequestTurn(path[kD], line, true, true) && drain.wakes == 1 && drain.settlements == 1 &&
                   ! line->aborting,
               "C's cancellation interrupted D's drain or settled the observer twice");
    twfRequireEqualText(events.seq, "BCzE", "D's final byte did not reach E before Finish");
    checkDeath(line);
    clock_ms = 0;
    wloopUpdateTime(env->loop);
}

static void retireBehindInput(tunnel_t *t, line_t *companion)
{
    twfRequire(companion == other_line, "transition request ran on the wrong line");
    retireB(t, outer_line);
}

static void releaseBeforeRetirement(void *ctx)
{
    line_t *line = ctx;
    twfRequire(line == outer_line && ! lineCanStartWork(line, path[kB]), "a retained wake admitted new work");
    checkProtectedState(path[kB], line);
    tunnelReleaseUpstreamInput(path[kB], line);
}

static void caseParkedTransition(twf_worker_env_t *env)
{
    clock_ms         = __real_getHRTimeUs() / 1000U + 1;
    other_line       = createLine(path[kA]);
    path[kB]->fnEstD = retireBehindInput;
    tunnelNextUpstreamInit(path[kA], other_line);
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        twfSetCase("a companion cannot retire a receiver ahead of its parked input");
        request_close = mode != 0;
        events = abort_order = (twf_trace_t) {0};
        outer_line           = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], outer_line);
        tunnel_drain_t wake = {0};
        twfRequire(tunnelRetainDrain(path[kB], outer_line, &wake), "could not retain a gate wake");
        tunnelHoldUpstreamInput(path[kB], outer_line);
        tunnelNextUpstreamPayload(path[kA], outer_line, payload(outer_line, 'x'));
        if (mode == 3)
        {
            memoryZero(&drain, sizeof(drain));
            drain.owner         = path[kB];
            drain.line          = outer_line;
            drain.submitted     = clock_ms;
            path[kB]->fnFinishU = deferInput;
            closeHere(path[kA], outer_line);
        }
        tunnelPrevDownstreamEst(path[kC], other_line);
        twfRequire(! events.len && ! lineRunnableEventCount(outer_line) &&
                       outer_line->backlog_count == (mode == 3 ? 3U : 2U) &&
                       ! wloopDeferPending(&env->worker.dispatch.wake) && ! lineCanStartWork(outer_line, path[kB]) &&
                       outer_line->close_deadline_ms == (request_close ? clock_ms + GSTATE.line_close_timeout_ms : 0),
                   "cleanup skipped held input, spun while blocked or lost its deadline");
        if (mode == 2)
        {
            clock_ms = outer_line->close_deadline_ms;
            expireIdle(env);
            twfRequireEqualText(abort_order.seq, "BCDEA", "deadline failed to retire a parked close request");
            twfRequireEqualText(events.seq, "k", "timeout permitted input or ordinary Finish");
            twfRequire(! tunnelRunDrain(&wake, rejectDecision, NULL), "late gate wake survived expiry");
        }
        else
        {
            twfRequire(tunnelRunDrain(&wake, releaseBeforeRetirement, outer_line), "pending transition lost its wake");
            if (mode == 3)
            {
                twfRequire(tunnelFinishIsDeferred(path[kB], outer_line) && ! outer_line->backlog_count &&
                               drain.finishes == 1,
                           "the pending request displaced a deferred Finish");
                path[kB]->fnFinishU = finishUp;
                tunnelCompleteFinish(path[kB], outer_line);
            }
            twfRequireEqualText(events.seq,
                                mode == 0   ? "[x]k"
                                : mode == 3 ? "[x]BCDEk"
                                            : "[x]kCDEA",
                                "earlier input or Finish lost its place at the receiver");
            if (! request_close)
            {
                checkTransparent(path[kB], outer_line);
                closeHere(path[kA], outer_line);
            }
        }
        checkDeath(outer_line);
    }
    outer_line = NULL;
    closeHere(path[kA], other_line);
    checkDeath(other_line);
    other_line       = NULL;
    path[kB]->fnEstD = tunnelDefaultDownstreamEst;
    clock_ms         = 0;
    wloopUpdateTime(env->loop);
}

static delivery_result_t refuseRequired(void *ctx)
{
    twfRequire(ctx == drain.line && ! drain.line->aborting && ! admission.commits++,
               "required delivery retried or attempted after failure");
    return kDeliveryFailLine;
}

static void settleRequired(void *ctx, bool delivered)
{
    line_t *line = ctx;
    twfRequire(! delivered && line->aborting && ! lineCanStartWork(line, path[kD]) && ! admission.settlements++,
               "required failure did not close admission before settlement");
}

static void submitLast(void *ctx)
{
    line_t                         *line   = ctx;
    const tunnel_payload_delivery_t grant  = {.context = line, .commit = refuseRequired, .settle = settleRequired};
    bool                            parked = tunnelInputHeld(path[kD], line, true);
    twfRequire(tunnelSubmitPayload(path[kC], line, true, payload(line, 'z'), NULL, &grant) ==
                   (parked ? kTunnelPayloadQueued : kTunnelPayloadRefused),
               "wrong result for the final required output");
    checkProtectedState(path[kC], line);
    if (! parked)
        twfRequire(line->aborting && ! abort_order.len && ! tunnelCanSend(path[kC], line, true),
                   "failure remained reversible or cleanup interrupted the final writer");
}

static void failDuringFinish(tunnel_t *t, line_t *line)
{
    finishUp(t, line);
    submitLast(line);
}

static void caseFailedFinish(twf_worker_env_t *env)
{
    clock_ms = __real_getHRTimeUs() / 1000U + 1;
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        twfSetCase("a rejected final grant wins against inline, deferred and already submitted Finish");
        admission = (admission_trace_t) {0};
        line_t *line;
        if (mode == 0)
        {
            events = abort_order = (twf_trace_t) {0};
            line                 = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], line);
            memoryZero(&drain, sizeof(drain));
            drain.line = line;
            twfRequire(tunnelFinishDelivery(path[kA], line, true, drainSettled, &drain),
                       "terminal observation refused");
            path[kC]->fnFinishU = failDuringFinish;
            closeHere(path[kA], line);
            path[kC]->fnFinishU = finishUp;
        }
        else
        {
            line = beginDeferred(kC);
            if (mode == 2)
                tunnelHoldUpstreamInput(path[kD], line);
            twfRequire(tunnelRunDrain(&drain.wake, submitLast, line), "missing final writer wake");
            if (mode == 2)
            {
                tunnelCompleteFinish(path[kC], line);
                twfRequire(! admission.commits && ! drain.settlements && line->backlog_count == 2 &&
                               ! lineRunnableEventCount(line),
                           "parked grant committed or Finish passed the required output");
                tunnelReleaseUpstreamInput(path[kD], line);
            }
        }
        twfRequireEqualText(events.seq, "BC", "a failed final output propagated a successful Finish");
        twfRequireEqualText(abort_order.seq,
                            mode == 0   ? "BCDE"
                            : mode == 1 ? "CDE"
                                        : "DE",
                            "failure missed an attached slot or cleaned a retired sender again");
        twfRequire(line->aborting && ! lineIsAlive(line) && ! line->close_item && ! line->default_budget.used.charge &&
                       admission.commits == 1 && admission.settlements == 1 && drain.settlements == 1 &&
                       ! drain.success,
                   "required failure leaked a grant, charge or terminal obligation");
        checkDeath(line);
    }
    clock_ms = 0;
    wloopUpdateTime(env->loop);
}

static unsigned competing_closes;

static void closeBoth(void *ctx)
{
    line_t *line = ctx;
    // Both Finish records will park at C. The slot stays active until
    // older input runs, but it no longer has a peer for its drain.
    tunnelHoldPressure(path[kD], line, true);
    twfRequire(tunnelWriteDrain(path[kC], line, true) == kTunnelFlowWaiting &&
                   tunnelRequestTurn(path[kC], line, true, true) &&
                   tunnelNotifyOutputSealed(path[kC], line, false, false),
               "could not arm a drain and an independent close watch");
    closeHere(path[kB], line);
    closeHere(path[kD], line);
    twfRequire(lineCanStartWork(line, path[kC]) && ! tunnelRetryPending(path[kC], line, true) &&
                   ! tunnelNotifyPending(path[kC], line, true, kNotifyTurn) &&
                   tunnelNotifyPending(path[kC], line, false, kNotifyOutputSealed),
               "second seal kept a drain or canceled an active protocol's independent watch");
    if (competing_closes)
    {
        // Check before releasing older input. The fully blocked case
        // leaves its unused token for cleanup to revoke.
        checkCanceledDrain(line);
        tunnelReleaseUpstreamInput(path[kC], line);
        tunnelReleaseDownstreamInput(path[kC], line);
    }
}

static input_result_t competingInput(tunnel_t *t, line_t *line, input_t *incoming)
{
    sbuf_t    *buf  = inputTake(incoming);
    const char byte = consume(line, buf);
    twfRequire(t == path[kC] && (byte == 'x' || byte == 'y'), "undeliverable input reached a closed edge");
    if (byte == 'x')
        tunnelHoldUpstreamInput(t, line);
    else
        tunnelHoldDownstreamInput(t, line);
    return kInputReady;
}

static void caseCompetingCloses(twf_worker_env_t *env)
{
    twfSetCase("both neighbors close before a drain, during a deferred Finish or before a second block");
    clock_ms             = __real_getHRTimeUs() / 1000U + 1;
    path[kC]->onProtocolProgress = path[kC]->onRetryUpstream = rejectProgress;
    path[kC]->fnPayloadU = path[kC]->fnPayloadD = competingInput;
    path[kC]->fnFinishU                         = deferInput;
    for (competing_closes = 0; competing_closes < 3; ++competing_closes)
    {
        events       = (twf_trace_t) {0};
        line_t *line = createLine(path[kA]);
        tunnelNextUpstreamInit(path[kA], line);
        memoryZero(&drain, sizeof(drain));
        drain.line                                                  = line;
        drain.owner                                                 = path[kC];
        drain.submitted                                             = clock_ms;
        ((dispatch_state_t *) lineGetState(line, path[kC]))->record = true;
        twfRequire(tunnelRetainDrain(path[kC], line, &drain.wake) &&
                       tunnelFinishDelivery(path[kB], line, true, drainSettled, &drain),
                   "failed to arm a competing close");
        tunnelHoldUpstreamInput(path[kC], line);
        tunnelHoldDownstreamInput(path[kC], line);
        tunnelNextUpstreamPayload(path[kB], line, payload(line, 'x'));
        tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'y'));
        if (competing_closes == 2)
        {
            tunnelNextUpstreamPayload(path[kB], line, payload(line, 'z'));
            tunnelPrevDownstreamPayload(path[kD], line, payload(line, 'z'));
        }
        wloopInvokeNormalCallback(env->loop, closeBoth, line);
        twfRequire(! lineIsAlive(line) && ! line->aborting && ! line->close_item && ! line->backlog_count &&
                       ! drain.wake.line && ! tunnelRunDrain(&drain.wake, rejectDecision, NULL) && ! drain.success &&
                       drain.settlements == 1,
                   "the lost drain stranded a slot, granted success or kept a stale wake");
        twfRequireEqualText(events.seq,
                            ! competing_closes      ? "AkE"
                            : competing_closes == 1 ? "AxyCkE"
                                                    : "AxykE",
                            "competing closes skipped remaining eligible work or repeated cleanup");
        checkDeath(line);
    }
    path[kC]->fnPayloadU = tunnelDefaultUpstreamPayload;
    path[kC]->fnPayloadD = payloadDown;
    path[kC]->fnFinishU  = finishUp;
    clock_ms             = 0;
    wloopUpdateTime(env->loop);
}

static char     drop_log[1024];
static unsigned drop_lines;

static void captureDrop(int level, const char *bytes, int length)
{
    discard level;
    ++drop_lines;
    const size_t count = min((size_t) max(length, 0), sizeof(drop_log) - 1);
    memoryCopy(drop_log, bytes, count);
    drop_log[count] = '\0';
}

static void startDropCapture(twf_worker_env_t *env)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "could not create the network logger");
    loggerSetHandler(logger, captureDrop);
    env->worker.dispatch.drops = (log_rate_limiter_t) {0};
    drop_lines                 = 0;
    drop_log[0]                = '\0';
}

static void refuseUpload(size_t size, const tunnel_budget_observer_t *owner)
{
    line_t *line = createLine(path[kA]);
    tunnelNextUpstreamInit(path[kA], line);
    if (owner)
    {
        buffer_budget_t *budget = line->directions[true].budget;
        twfRequire(lineTryRebindBudget(path[kA], line, true, budget, SIZE_MAX), "an empty line refused its owner");
        lineObserveBudget(path[kA], line, true, owner);
    }
    tunnelHoldUpstreamInput(path[kC], line);
    twfRequire(tunnelSubmitPayload(path[kB], line, true, queuedAllocation(size, 1), NULL, NULL) ==
                   kTunnelPayloadRefused,
               "an oversized upload was admitted");
    checkDeath(line);
}

static void caseDropReport(twf_worker_env_t *env)
{
    twfSetCase("WW reports a connection that it drops itself, a flood in one line");
    startDropCapture(env);
    refuseUpload(kLineQueueLimit + 1U, NULL);
    twfRequire(drop_lines == 1 && strstr(drop_log, "input limit reached (node=<internal>") &&
                   strstr(drop_log, "direction=upstream, new_bytes=8") && strstr(drop_log, "held_bytes=0, ") &&
                   strstr(drop_log, "dropped=1, "),
               "the refused input was silent or lost its reason");
    refuseUpload(kLineQueueLimit + 1U, NULL);
    twfRequire(drop_lines == 1, "a flood repeated the report");
    env->worker.dispatch.drops           = (log_rate_limiter_t) {0};
    const tunnel_budget_observer_t owner = {.update = refuseParkedCharge};
    refuseUpload(1, &owner);
    twfRequire(drop_lines == 2 && strstr(drop_log, "buffer limit of its owner reached"),
               "a group limit was reported as the line's own");
    networkloggerDestroy();

    twfSetCase("WW reports a close that outlives its deadline");
    startDropCapture(env);
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 1;
    clock_ms                     = __real_getHRTimeUs() / 1000U + 1;
    line_t *line                 = startClosing(kC);
    ++clock_ms;
    expireIdle(env);
    twfRequire(drop_lines == 1 && strstr(drop_log, "line-close-timeout-ms passed"), "the expired close was silent");
    checkDeath(line);
    clock_ms                     = 0;
    GSTATE.line_close_timeout_ms = previous;
    networkloggerDestroy();
}
