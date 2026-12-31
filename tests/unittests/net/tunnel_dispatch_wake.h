#pragma once

/* A → B → C → D → E. C owns the registrations on the borrowed line.
 * The fixture keeps their storage for observation through cleanup. */
static struct
{
    tunnel_wake_t timer, later;
    unsigned      ticks;
} wakes;

static input_result_t observeWakeInput(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    consume(line, inputTake(input));
    return kInputReady;
}

static void runWake(void *context)
{
    line_t *line = context;
    twfRequire(! tunnelWakePending(&wakes.timer) && ! tunnelWakePending(&wakes.later),
               "one-shot or deferral was still pending on entry");
    twfRequire(tunnelRunCallback(path[kC], line, rejectDecision, NULL) == kTunnelCallbackBusy &&
                   tunnelRunCallback(path[kD], line, rejectDecision, NULL) == kTunnelCallbackBusy,
               "a nested operation replaced the active frame");
    twfRecord(&events, '[');
    tunnelNextUpstreamPayload(path[kC], line, payload(line, 'd'));
    tunnelUpstreamPayload(path[kC], line, payload(line, 'c'));
    twfRequire(! inputHasItem(tunnelInput(path[kC], line, true)) && tunnelReceiverPayloadPending(path[kC], line, true),
               "self delivery entered its own protected callback");
    twfRecord(&events, ']');
}

static void runIndependent(void *context)
{
    twfRequire(tunnelRunCallback(path[kC], context, runWake, context) == kTunnelCallbackRan, "callback was denied");
    twfRequireEqualText(events.seq, "[d]", "a protected entry drained past the outer loop callback");
}

static void periodicWake(void *context)
{
    line_t *line = context;
    twfRequire(tunnelWakePending(&wakes.timer), "periodic timer retired before callback");
    if (++wakes.ticks == 1)
    {
        twfRequire(tunnelTimerReset(&wakes.timer, 3), "periodic timer could not reset itself");
        return;
    }
    tunnelMakeTransparent(path[kC], line);
}

static void rearmWake(void *context)
{
    twfRequire(! tunnelWakePending(&wakes.timer) &&
                   tunnelDefer(path[kC], context, &wakes.timer, kTunnelWakeOrdinary, runWake, context),
               "a fired timer could not reuse its registration");
}

static void caseProtectedWakes(twf_worker_env_t *env)
{
    twfSetCase("ordinary callbacks, deadlines and deferrals occupy the same slot as Payload");
    clock_ms             = __real_getHRTimeUs() / 1000U + 1;
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = observeWakeInput;
    line_t   *line                              = inputLine(kAddressContextTransportTcp);
    tunnel_t *owner                             = path[kC];
    wloopInvokeNormalCallback(env->loop, runIndependent, line);
    twfRequireEqualText(events.seq, "[d]c", "callback lost its held delivery");
    twfRequire(tunnelTimerArmDeadline(owner, line, &wakes.timer, 1, kTunnelWakeOrdinary, runWake, line) &&
                   tunnelWakeIsTimer(&wakes.timer) && tunnelTimerReset(&wakes.timer, 3),
               "could not arm and reset a deadline");
    ++clock_ms;
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[d]c", "old deadline fired after reset");
    clock_ms += 2;
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[d]c[d]c", "timer sent outside its protected frame");
    twfRequire(tunnelTimerArm(owner, line, &wakes.timer, 1, false, kTunnelWakeOrdinary, rearmWake, line),
               "ordinary one-shot refused");
    ++clock_ms;
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(tunnelWakePending(&wakes.timer) && ! tunnelWakeIsTimer(&wakes.timer),
               "the old callback consumed its replacement");
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "[d]c[d]c[d]c", "deferral sent outside its protected frame");
    path[kC]->fnPayloadU = path[kD]->fnPayloadU = tunnelDefaultUpstreamPayload;

    twfSetCase("transparent cleanup revokes the executing periodic timer and a captured deferral");
    twfRequire(tunnelTimerArm(owner, line, &wakes.timer, 1, true, kTunnelWakeOrdinary, periodicWake, line),
               "periodic timer refused");
    ++clock_ms;
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(wakes.ticks == 1 && tunnelDefer(owner, line, &wakes.later, kTunnelWakeOrdinary, rejectDecision, NULL),
               "reset or sibling registration failed");
    clock_ms += 3;
    discard wloopProcessEvents(env->loop, 0);
    checkTransparent(owner, line);
    twfRequire(wakes.ticks == 2 && ! tunnelWakePending(&wakes.timer) && ! tunnelWakePending(&wakes.later) &&
                   tunnelRunCallback(owner, line, rejectDecision, NULL) == kTunnelCallbackDenied &&
                   ! tunnelTimerArmDeadline(owner, line, &wakes.timer, 1, kTunnelWakeOrdinary, rejectDecision, NULL),
               "a transparent slot retained or readmitted a wake");
    tunnelWakeCancel(&wakes.timer);
    closeHere(path[kA], line);
    checkDeath(line);
    clock_ms = 0;
}

static void completeWakeFinish(void *context)
{
    line_t *line = context;
    twfRequire(tunnelFinishIsDeferred(path[kC], line) && ! tunnelWakePending(&wakes.timer),
               "promoted deadline did not enter the deferred slot");
    twfRecord(&events, 't');
    tunnelCompleteFinish(path[kC], line);
}

static void promoteWake(tunnel_t *t, line_t *line)
{
    finishUp(t, line);
    tunnelDeferFinish(t, line);
    twfRequire(tunnelWakeAllowDrain(&wakes.timer), "Finish could not promote its original deadline");
}

static void caseWakeFinish(twf_worker_env_t *env)
{
    twfSetCase("Finish promotes only its required timer without restarting it");
    clock_ms        = __real_getHRTimeUs() / 1000U + 1;
    tunnel_t *owner = path[kC];
    line_t   *line  = inputLine(kAddressContextTransportTcp);
    twfRequire(tunnelTimerArmDeadline(owner, line, &wakes.timer, 4, kTunnelWakeOrdinary, completeWakeFinish, line) &&
                   tunnelDefer(owner, line, &wakes.later, kTunnelWakeOrdinary, rejectDecision, NULL),
               "could not prepare ordinary wakes");
    clock_ms += 3;
    owner->fnFinishU = promoteWake;
    closeHere(path[kA], line);
    owner->fnFinishU       = finishUp;
    tunnel_wake_t ordinary = {0};
    twfRequire(tunnelRunCallback(owner, line, rejectDecision, NULL) == kTunnelCallbackDenied &&
                   ! tunnelTimerArmDeadline(owner, line, &ordinary, 1, kTunnelWakeOrdinary, rejectDecision, NULL),
               "deferred Finish admitted ordinary work");
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(! tunnelWakePending(&wakes.later) && tunnelWakePending(&wakes.timer),
               "denied deferral remained published or canceled its sibling");
    ++clock_ms;
    discard wloopProcessEvents(env->loop, 0);
    twfRequireEqualText(events.seq, "BCtDE", "promotion restarted or bypassed the closing deadline");
    checkDeath(line);

    twfSetCase("an independent callback observes an expired close before the sweep");
    uint32_t previous            = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 1;
    line                         = startClosing(kC);
    ++clock_ms;
    twfRequire(tunnelRunCallback(owner, line, rejectDecision, NULL) == kTunnelCallbackDenied && line->aborting,
               "independent entry missed a closing deadline behind parked input");
    checkDeath(line);

    twfSetCase("an expired close bars a retained wake and revokes remaining work");
    line = beginDeferred(kC);
    twfRequire(tunnelDefer(owner, line, &wakes.later, kTunnelWakeDrain, rejectDecision, NULL) &&
                   tunnelTimerArmDeadline(owner, line, &wakes.timer, 60000, kTunnelWakeDrain, rejectDecision, NULL),
               "drain permissions refused");
    clock_ms = twfCloseDeadlineMS(line);
    discard wloopProcessEvents(env->loop, 0);
    twfRequire(line->aborting && ! tunnelWakePending(&wakes.later) && ! tunnelWakePending(&wakes.timer) &&
                   ! drain.wake.line,
               "expired close retained a wake");
    checkDeath(line);
    GSTATE.line_close_timeout_ms = previous;
    clock_ms                     = 0;
    wloopUpdateTime(env->loop);
}
