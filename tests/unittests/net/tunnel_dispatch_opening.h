#pragma once

/* A owns the TCP line. B owes a response, C becomes transparent, D
 * supplies a grant and E loses its pending socket under control authority. */
static void openingInit(tunnel_t *self, line_t *line)
{
    attach(self, line);
    tunnelSetOpenFailureRole(self, line, self == path[kB] ? kOpenFailureAnswer : kOpenFailureRelay);
    tunnelNextUpstreamInit(self, line);
}

static line_t *openingLine(bool relay)
{
    path[kB]->fnInitU = path[kD]->fnInitU = openingInit;
    if (relay)
        path[kC]->fnInitU = openingInit;
    line_t *line      = inputLine(kAddressContextTransportTcp);
    path[kB]->fnInitU = path[kC]->fnInitU = path[kD]->fnInitU = initUp;
    return line;
}

static void observeRejection(tunnel_t *self, line_t *line)
{
    twfRequire(wloopCurrentThreadInNormalCallback(getCurrentWorkerLoop()), "rejection ran from control cleanup");
    twfRequire(tunnelOpenFailure(self, line) == (self == path[kB] ? kLineFailureConnect : kLineFailureNone),
               "opening result escaped its answering Finish");
    finishDown(self, line);
}

static void rejectFromControl(void *context)
{
    line_t *line = context;
    twfRequire(! wloopCurrentThreadInNormalCallback(getCurrentWorkerLoop()), "terminal callback had normal authority");
    twfRequire(tunnelTryRejectOpen(path[kE], line, kLineFailureConnect, ECONNREFUSED),
               "eligible opening refusal was not handled");
    twfRequire(! lineCanStartWork(line, path[kE]) && ! tunnelCanSend(path[kD], line, true) && ! events.len &&
                   ! abort_order.len,
               "failed endpoint stayed open or ran protocol work inline");
}

static void cancelOpeningObserver(void *context, bool delivered)
{
    unsigned *count = context;
    twfRequire(! delivered && ! (*count)++, "rejected opening acknowledged a Finish or canceled it twice");
}

static void caseOpeningFailure(twf_worker_env_t *env)
{
    twfSetCase("neither an opaque protocol nor its transparent successor state permits a reply");
    for (unsigned transparent = 0; transparent < 2; ++transparent)
    {
        line_t *line = openingLine(false);
        if (transparent)
            makeTransparent(path[kC], line);
        twfRequire(! tunnelTryRejectOpen(path[kE], line, kLineFailureConnect, ECONNREFUSED) &&
                       ! lineHasCloseDeadline(line) && lineCanStartWork(line, path[kE]),
                   "unknown hop allowed rejection");
        tunnelFailLine(path[kE], line);
        twfRequire(line->failure.cause == kLineFailureConnect && ! events.len, "unhandled loss sent Finish");
        checkDeath(line);
    }

    twfSetCase("an answering slot must still own its protocol when rejection arrives");
    for (unsigned queued = 0; queued < 2; ++queued)
    {
        line_t *line = openingLine(true);
        wloopEnterOperation();
        if (queued)
            wloopInvokeControlCallback(env->loop, rejectFromControl, line);
        makeTransparent(path[kB], line);
        checkTransparent(path[kB], line);
        if (! queued)
        {
            twfRequire(! tunnelTryRejectOpen(path[kE], line, kLineFailureConnect, ECONNREFUSED),
                       "a transparent answerer accepted an opening rejection");
            tunnelFailLine(path[kE], line);
        }
        wloopLeaveOperation(env->loop);
        twfRequire(line->aborting && line->failure.cause == kLineFailureConnect &&
                       (! queued || line->failure.abort_cause == kLineFailureDelivery),
                   "rejection reached a retired answering protocol");
        twfRequireEqualText(events.seq, queued ? "DC" : "", "rejection reached the client without an answerer");
        checkDeath(line);
    }

    twfSetCase("a failed opening seals before runnable input and cannot complete an observed write");
    path[kA]->fnFinishD = path[kB]->fnFinishD = path[kD]->fnFinishD = observeRejection;
    enum
    {
        kAnswer,
        kExpire,
        kNoDeadline,
        kHardAbort
    };
    for (unsigned mode = kAnswer; mode <= kHardAbort; ++mode)
    {
        line_t *line = openingLine(true);
        makeTransparent(path[kC], line);
        unsigned upstream = 0, downstream = 0;
        twfRequire(tunnelFinishDelivery(path[kD], line, true, cancelOpeningObserver, &upstream) &&
                       tunnelFinishDelivery(path[kE], line, false, cancelOpeningObserver, &downstream),
                   "failed to observe opening handoffs");
        tunnelHoldUpstreamInput(path[kE], line);
        admission = (admission_trace_t) {0};
        twfRequire(checkedInput(path[kD], line, true, payload(line, 'x')) == kTunnelPayloadQueued,
                   "expected a pending upload");
        wloopEnterOperation();
        tunnelReleaseUpstreamInput(path[kE], line);
        twfRequire(lineRunnableEventCount(line) == 1, "upload was not runnable before failure");
        refuse_entry = mode == kNoDeadline;
        wloopInvokeControlCallback(env->loop, rejectFromControl, line);
        refuse_entry = false;
        // The upload stays queued until the rejection action or Abort cancels it.
        twfRequire(lineRunnableEventCount(line) == (mode == kNoDeadline ? 1U : 2U) &&
                       tunnelDispatchHasRunnableEntries(line),
                   "the pending upload and its rejection action were not counted independently");
        twfRequire(! admission.settlements && tunnelOpenFailure(path[kB], line) == kLineFailureNone,
                   "rejection interrupted its terminal source");
        if (mode == kExpire)
            clock_ms = twfCloseDeadlineMS(line);
        if (mode == kHardAbort)
            tunnelFailLineWithCause(path[kD], line, kLineFailurePolicy, 0);
        wloopLeaveOperation(env->loop);
        clock_ms = 0;
        wloopUpdateTime(env->loop);
        const line_failure_t expected[] = {
            kLineFailureNone, kLineFailureCloseDeadline, kLineFailureCapacity, kLineFailurePolicy};
        twfRequire(line->failure.cause == kLineFailureConnect && line->failure.abort_cause == expected[mode] &&
                       line->failure.error == ECONNREFUSED && line->aborting == (mode != kAnswer) && upstream == 1 &&
                       downstream == 1 && admission.settlements == 1 && ! admission.commits &&
                       ! line->default_budget.used.charge,
                   "rejection lost its cause, input or settlement");
        twfRequireEqualText(events.seq, mode == kAnswer ? "DBA" : "", "incorrect rejected-opening Finish order");
        checkDeath(line);
    }
    path[kA]->fnFinishD = path[kB]->fnFinishD = path[kD]->fnFinishD = finishDown;
}
