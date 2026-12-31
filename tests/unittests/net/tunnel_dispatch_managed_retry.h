#pragma once

/* A receiver already on the stack queues its own handoff. This stops C's
 * writer until the outer operation returns without pausing production. */
static void queueBusyHandoff(void *context)
{
    line_t *line = context;
    tunnelUpstreamPayload(path[kD], line, payload(line, 'x'));
    twfRequire(tunnelReceiverPayloadPending(path[kD], line, true) && ! tunnelConsumerPaused(path[kC], line, true),
               "busy receiver did not queue its handoff independently of pressure");
}

static void caseRetryConflicts(twf_worker_env_t *env)
{
    static const struct
    {
        bool producer_first;
        tunnel_progress_t (*conflict)(tunnel_t *, line_t *, bool);
        const char *name;
    } cases[] = {
        {false, tunnelProduce, "an outstanding write rejects production"},
        {true, tunnelWrite, "outstanding production rejects a write"},
        {false, tunnelYieldProducer, "an outstanding write rejects a producer yield"},
        {true, tunnelYieldWriter, "outstanding production rejects a writer yield"},
        {true, tunnelWriteDrain, "outstanding production cannot become a writer drain"},
    };

    tunnel_t *owner = path[kC];
    for (unsigned ready = 0; ready < 2; ++ready)
        for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
        {
            twfSetCase(cases[i].name);
            const bool producer    = cases[i].producer_first;
            owner->onRetryUpstream = producer ? observeUpstreamProducer : observeUpstreamWriter;
            line_t *line           = managedLine();
            line_t *peer           = createLine(path[kA]);
            tunnelNextUpstreamInit(path[kA], peer);
            wloopEnterOperation();
            if (! ready && producer)
            {
                // Earlier input at B fills the budget without holding C's consumer.
                tunnelHoldUpstreamInput(path[kB], line);
                queueGroup(path[kA], line, true, kLinePayloadLimit / 2, 0);
            }
            else if (! ready)
                twfSubmitWhileBusy(NULL, path[kD], line, true, queueBusyHandoff, line);
            twfRequire((producer ? tunnelWriteUpstream : tunnelProduceUpstream)(owner, line) == kTunnelFlowProceed,
                       "the second role must be immediately eligible before the first subscribes");
            const unsigned    refs = twfLineRefCount(line);
            tunnel_progress_t first;
            if (ready)
                first = (producer ? tunnelYieldProducer : tunnelYieldWriter)(owner, line, true);
            else
                first = (producer ? tunnelProduce : tunnelWrite)(owner, line, true);
            twfRequire(first == kTunnelFlowWaiting && tunnelRetryPending(owner, line, true) &&
                           twfLineRefCount(line) == refs,
                       "the first operation failed to register exactly one retry");
            const tunnel_progress_t second = cases[i].conflict(owner, line, true);
            twfRequireEqualU32(second,
                               kTunnelFlowStopped,
                               ready ? "accepted a conflict before entry" : "accepted a conflict while parked");
            twfRequire(line->aborting && line->failure.cause == kLineFailureMisuse &&
                           line->failure.slot == owner->chain_index && line->failure.direction == kLineFailureUpload,
                       "conflicting retry was not attributed to the requesting slot");
            wloopLeaveOperation(env->loop);
            twfRequireEqualText(abort_order.seq, "BCDEA", "a conflict failed to retire all participants once");
            twfRequire(managed.cleanups == kCount && ! managed.produced[true] && ! managed.writable[true] &&
                           ! managed.producer_stops && ! managed.writer_stops,
                       "a conflicting request ran a retry or changed the companion");
            managedDeath(line);
            twfRequire(lineCanStartWork(peer, owner) && tunnelWriteUpstream(owner, peer) == kTunnelFlowProceed,
                       "a conflict stopped another line on the same slot");
            closeHere(path[kA], peer);
            managedDeath(peer);
        }
    owner->onRetryUpstream = observeUpstreamWriter;
}

/* The phase belongs to C. A timer and a retry share its single cursor. */
static tunnel_progress_t attemptRetry(tunnel_t *t, line_t *line, bool yield)
{
    const managed_slot_t *slot = lineGetState(line, t);
    if (slot->phase == kManagedGenerate)
        return yield ? tunnelYieldUpstreamProducer(t, line) : tunnelProduceUpstream(t, line);
    twfRequire(slot->phase == kManagedWrite, "no owner for the retry");
    return yield ? tunnelYieldWriter(t, line, true) : tunnelWriteUpstream(t, line);
}

static void observeRetry(tunnel_t *t, line_t *line)
{
    const managed_slot_t *slot = lineGetState(line, t);
    checkProtectedState(t, line);
    twfRequire(! tunnelRetryPending(t, line, true) && attemptRetry(t, line, false) == kTunnelFlowProceed,
               "the retry failed to unlink before entry or started without permission");
    twfRecord(&events, slot->phase == kManagedGenerate ? 'p' : 'w');
}

static void rearmRetry(tunnel_t *t, line_t *line)
{
    observeRetry(t, line);
    twfRequire(twfLineRefCount(line) == 3, "the current turn lost its hold or inherited an old one");
    if (events.len == 3)
    {
        tunnelCloseFrom(t, line);
        return;
    }

    // Rearm the same operation once. Its second turn completes that job
    // and hands the next turn to the other role before returning.
    managed_slot_t *slot = lineGetState(line, t);
    if (events.len == 2)
        slot->phase = slot->phase == kManagedWrite ? kManagedGenerate : kManagedWrite;
    twfRequire(attemptRetry(t, line, true) == kTunnelFlowWaiting && tunnelRetryPending(t, line, true) &&
                   twfLineRefCount(line) == 3,
               "rearming lost the current callback reference or took a second one");
}

static void repeatPendingRetry(tunnel_t *t, line_t *line)
{
    twfRequire(tunnelRetryPending(t, line, true) && twfLineRefCount(line) == 2 &&
                   attemptRetry(t, line, false) == kTunnelFlowWaiting &&
                   attemptRetry(t, line, true) == kTunnelFlowWaiting && tunnelRetryPending(t, line, true) &&
                   twfLineRefCount(line) == 2 && ! events.len,
               "a repeated check or matching yield consumed or duplicated the pending turn");
}

static void retryFromTimer(wtimer_t *timer)
{
    line_t   *line  = weventGetUserdata(timer);
    tunnel_t *owner = path[kC];
    twfRequire(tunnelDispatchAdmitCallback(line, owner) && tunnelConsumerPaused(owner, line, true),
               "the independent retry lost its slot or arrived after release");
    repeatPendingRetry(owner, line);
    setConsumerHold(line, true, false);
    twfRequire(! tunnelConsumerPaused(owner, line, true), "release did not make the pending turn eligible");
    repeatPendingRetry(owner, line);
}

static void caseRetryOwner(twf_worker_env_t *env)
{
    twfSetCase("a timer cannot steal a parked or ready retry and the callback can rearm and retire itself");
    tunnel_t *owner        = path[kC];
    owner->onRetryUpstream = rearmRetry;
    for (unsigned producer = 0; producer < 2; ++producer)
    {
        line_t         *line = managedLine();
        managed_slot_t *slot = lineGetState(line, owner);
        slot->phase          = producer ? kManagedGenerate : kManagedWrite;
        setConsumerHold(line, true, true);
        twfRequire(twfLineRefCount(line) == 2 && attemptRetry(owner, line, false) == kTunnelFlowWaiting,
                   "the first check failed to park under delivered pressure");
        repeatPendingRetry(owner, line);
        requireParkedFlow(env);

        // The observation reference covers this one-shot timer and the
        // self-close at the end of the last turn.
        clock_ms        = __real_getHRTimeUs() / 1000U + 1;
        wtimer_t *timer = wtimerAddDeadline(env->loop, retryFromTimer, 1);
        twfRequire(timer != NULL, "could not arm the independent retry");
        weventSetUserData(timer, line);
        clock_ms += 2;
        twfRequire(wloopProcessEvents(env->loop, 0) >= 0 && ! twfComponentTimers(env->loop),
                   "the retry timer failed to settle");
        clock_ms = 0;
        wloopUpdateTime(env->loop);
        twfRequireEqualText(events.seq, producer ? "ppw" : "wwp", "the new turn was lost or repeated on return");
        twfRequire(! lineIsAlive(line) && ! line->backlog_count, "rearming left a live line or control");
        twfRequire(! line->aborting && managed.cleanups == kCount, "the final retry failed to close its slot");
        managedDeath(line);
    }
    owner->onRetryUpstream = observeUpstreamWriter;
}

static void caseRetryReuse(twf_worker_env_t *env)
{
    twfSetCase("canceling a parked or ready retry frees the same slot for the other role");
    tunnel_t *owner        = path[kC];
    owner->onRetryUpstream = observeRetry;
    path[kB]->fnPayloadU   = receiveGroup;
    for (unsigned producer = 0; producer < 2; ++producer)
        for (unsigned ready = 0; ready < 2; ++ready)
        {
            line_t         *line = managedLine();
            managed_slot_t *slot = lineGetState(line, owner);
            slot->phase          = producer ? kManagedGenerate : kManagedWrite;
            if (producer)
            {
                // Queue behind C so the first retry depends only on high water.
                tunnelHoldUpstreamInput(path[kB], line);
                queueGroup(path[kA], line, true, kMiB, 0);
                twfRequire(lineTryRebindBudget(owner, line, true, NULL, 2 * kMiB),
                           "could not set the producer high watermark");
            }
            else
                tunnelHoldUpstreamInput(path[kD], line);
            const unsigned refs = twfLineRefCount(line);
            twfRequire(attemptRetry(owner, line, false) == kTunnelFlowWaiting, "the original job did not park");
            requireParkedFlow(env);
            wloopEnterOperation();
            if (ready)
            {
                if (producer)
                    twfRequire(lineTryRebindBudget(owner, line, true, NULL, 4 * kMiB),
                               "could not release the producer at low water");
                else
                    tunnelReleaseUpstreamInput(path[kD], line);
            }
            twfRequire(tunnelRetryPending(owner, line, true) && twfLineRefCount(line) == refs,
                       "the original retry disappeared before cancellation");
            for (unsigned i = 0; i < 2; ++i)
            {
                tunnelCancelUpstreamRetry(owner, line);
                twfRequire(! tunnelRetryPending(owner, line, true) && twfLineRefCount(line) == refs,
                           "cancellation retained the retry or released an unrelated reference");
            }

            if (producer)
                tunnelHoldUpstreamInput(path[kD], line);
            slot->phase = producer ? kManagedWrite : kManagedGenerate;
            twfRequire(attemptRetry(owner, line, true) == kTunnelFlowWaiting && tunnelRetryPending(owner, line, true) &&
                           twfLineRefCount(line) == refs,
                       "the replacement failed to install its own retry");
            wloopLeaveOperation(env->loop);
            if (producer)
            {
                twfRequire(! events.len && tunnelRetryPending(owner, line, true),
                           "the replacement writer missed its consumer hold");
                tunnelReleaseUpstreamInput(path[kD], line);
                twfRequireEqualText(events.seq, "w", "the replacement writer inherited a producer wait");

                // A fresh job between the watermarks must not wait for
                // the canceled producer's low watermark.
                twfRequire(lineTryRebindBudget(owner, line, true, NULL, 3 * kMiB),
                           "could not move between the watermarks");
                slot->phase = kManagedGenerate;
                twfRequire(attemptRetry(owner, line, true) == kTunnelFlowWaiting, "could not yield fresh production");
                twfRequireEqualText(events.seq, "wp", "the replacement producer inherited the old capacity latch");
                tunnelReleaseUpstreamInput(path[kB], line);
            }
            else
            {
                if (! ready)
                {
                    twfRequire(! events.len && tunnelRetryPending(owner, line, true),
                               "the replacement producer ignored the consumer hold");
                    tunnelReleaseUpstreamInput(path[kD], line);
                }
                twfRequireEqualText(events.seq, "p", "the replacement producer inherited a writer gate");
            }
            twfRequire(twfLineRefCount(line) == 2 && ! tunnelRetryPending(owner, line, true) &&
                           events.len == (producer ? 2U : 1U),
                       "reopening the old gate revived a canceled turn");
            closeHere(path[kA], line);
            managedDeath(line);
        }
    owner->onRetryUpstream = observeUpstreamWriter;
    path[kB]->fnPayloadU   = tunnelDefaultUpstreamPayload;
}

static void caseCanceledDrain(twf_worker_env_t *env)
{
    twfSetCase("an ordinary replacement cannot inherit a canceled writer's drain permission");
    tunnel_t *owner        = path[kC];
    owner->onRetryUpstream = observeRetry;
    for (unsigned producer = 0; producer < 2; ++producer)
    {
        line_t         *line = managedLine();
        managed_slot_t *slot = lineGetState(line, owner);
        slot->phase          = kManagedWrite;
        tunnelHoldUpstreamInput(path[kD], line);
        twfRequire(tunnelWriteDrain(owner, line, true) == kTunnelFlowWaiting, "the authorized writer did not park");
        // Its obligation is settled locally. A new job on the surviving
        // output must be revoked when C closes only its downstream edge.
        tunnelCancelUpstreamRetry(owner, line);
        slot->phase = producer ? kManagedGenerate : kManagedWrite;
        wloopEnterOperation();
        twfRequire(attemptRetry(owner, line, true) == kTunnelFlowWaiting && tunnelRetryPending(owner, line, true),
                   "the ordinary replacement failed to subscribe");
        tunnelCloseSide(owner, line, false);
        twfRequire(tunnelFinishIsDeferred(owner, line) && ! tunnelRetryPending(owner, line, true),
                   "the ordinary replacement kept an obsolete drain permission");
        wloopLeaveOperation(env->loop);
        tunnelReleaseUpstreamInput(path[kD], line);
        twfRequire(! events.len && ! line->aborting, "the canceled writer woke or forced Abort");
        tunnelCompleteFinish(owner, line);
        managedDeath(line);
    }
    owner->onRetryUpstream = observeUpstreamWriter;
}

static void caseImmediateRetry(void)
{
    twfSetCase("immediate checks and idle cancellation leave dispatch slots untouched");
    tunnel_t *owner = path[kC];
    line_t   *line  = managedLine();
    // C has no downstream hook.
    tunnelCancelDownstreamRetry(owner, line);
    twfRequire(! tunnelRetryPending(owner, line, false) && tunnelProduceDownstream(owner, line) == kTunnelFlowProceed &&
                   tunnelWriteDownstream(owner, line) == kTunnelFlowProceed &&
                   tunnelProduceDownstream(owner, line) == kTunnelFlowProceed &&
                   ! tunnelRetryPending(owner, line, false) && twfLineRefCount(line) == 2,
               "an immediate check subscribed or retained a role");
    for (unsigned i = 0; i < kCount; ++i)
        checkDispatchClear(path[i], line);
    closeHere(path[kA], line);
    managedDeath(line);
}

static void caseRetryRegistrationExpiry(twf_worker_env_t *env)
{
    twfSetCase("a producer loses its deadline between the output check and retry registration");
    memoryZero(&managed, sizeof(managed));
    events = abort_order    = (twf_trace_t) {0};
    tunnel_t *owner         = path[kC];
    owner->onRetryUpstream  = observeUpstreamProducer;
    clock_ms                = __real_getHRTimeUs() / 1000U + 1;
    line_t        *line     = startClosing(kC);
    const uint64_t deadline = twfCloseDeadlineMS(line);
    twfRequire(lineCanStartWork(line, owner) && tunnelCanSend(owner, line, true),
               "queued Finish did not leave the producer's output open");

    // The independent output check sees the last live millisecond.
    // Retry admission must reject expiry before installing a turn.
    wloopEnterOperation();
    clock_ms           = deadline - 1;
    advance_clock_once = true;
    twfRequire(tunnelCanSend(owner, line, true) && ! advance_clock_once && clock_ms == deadline,
               "the independent output check did not reach the deadline");
    twfRequire(tunnelYieldUpstreamProducer(owner, line) == kTunnelFlowStopped && line->aborting &&
                   ! tunnelRetryPending(owner, line, true) &&
                   (! line->progress_slots.next || list_empty(&line->progress_slots)),
               "registration at expiry installed a retry or left the producer linked");
    wloopLeaveOperation(env->loop);
    twfRequireEqualText(abort_order.seq, "CDE", "registration refusal missed a live borrower");
    twfRequire(! managed.produced[true] && ! managed.producer_stops && managed.cleanups == kCount,
               "a refused retry entered or left a participant behind");
    managedDeath(line);
    clock_ms = 0;
    wloopUpdateTime(env->loop);
    owner->onRetryUpstream = observeUpstreamWriter;
}

static void caseManagedRetry(twf_worker_env_t *env)
{
    caseRetryConflicts(env);
    caseRetryOwner(env);
    caseRetryReuse(env);
    caseCanceledDrain(env);
    caseImmediateRetry();
    caseRetryRegistrationExpiry(env);
}
