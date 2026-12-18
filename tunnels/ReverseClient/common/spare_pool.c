#include "structure.h"

#include "loggers/network_logger.h"

static void reverseclientReportQueueRefusal(wid_t wid, worker_message_cancel_reason_e reason)
{
    switch (reason)
    {
    case kWorkerMessageCancelTargetUnavailable:
    case kWorkerMessageCancelEnqueueFailure:
        LOGF("ReverseClient: failed to admit required connection-start task on worker %u", (unsigned) wid);
        if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
        {
            abortProgramNow(1);
        }
        break;
    case kWorkerMessageCancelAdmissionClosed:
    case kWorkerMessageCancelQuiesced:
    case kWorkerMessageCancelTeardown:
        break;
    }
}

static void reverseclientBeginConnectMessageCleanup(void *arg1, void *arg2, void *arg3,
                                                    worker_message_cancel_reason_e reason)
{
    discard     arg3;
    const wid_t wid = (wid_t) (uintptr_t) arg2;
    /* Only the owner queues reserved opens, so synchronous refusal is
     * owner-local. Accepted reservations are settled on the owner before
     * Quiesced. Unstarted worker teardown can only cancel initial refills,
     * which carry no reservation and have a separate cleanup. */
    if (UNLIKELY(! currentThreadOwnsWorker(wid)))
    {
        LOGF("ReverseClient: connecting reservation canceled outside worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }

    reverseclient_tstate_t *ts = tunnelGetState(arg1);
    assert(ts->workers[wid].connecting_count > 0);
    --ts->workers[wid].connecting_count;
    reverseclientReportQueueRefusal(wid, reason);
}

static void reverseclientBeginConnectMessageReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;

    const worker_t               *worker = worker_arg;
    tunnel_t                     *t      = arg1;
    reverseclient_tstate_t       *ts     = tunnelGetState(t);
    reverseclient_worker_state_t *state  = &ts->workers[worker->wid];

    // Let the first Init and handshake settle before spending another
    // reservation. Finish can still be queued behind this whole batch.
    if (tunnelFeedbackPending(&state->open_feedback) || state->retry_base_ms != 0)
    {
        assert(state->connecting_count > 0);
        --state->connecting_count;
        reverseclientRefill(t, worker->wid);
        return;
    }
    reverseclientOpenPair(t, worker->wid);
}

static void reverseclientRetryTimerFired(wtimer_t *timer)
{
    tunnel_t                     *t     = weventGetUserdata(timer);
    const wid_t                   wid   = getLoopWorkerWID(weventGetLoop(timer));
    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];

    // Drop the one-shot before opening. Init can immediately Finish or report Est.
    assert(state->retry_timer == timer && state->connecting_count == 0);
    state->retry_timer = NULL;
    weventSetUserData(timer, NULL);

    // Advance once per trial, even if several spares failed in the same batch.
    state->retry_base_ms = min(state->retry_base_ms * 2U, (uint32_t) kReverseClientRetryMaxMs);
    ++state->connecting_count;
    reverseclientOpenPair(t, wid);
}

void reverseclientRefill(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));

    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];
    if (state->stopping || tunnelFeedbackPending(&state->open_feedback) ||
        state->unused_count + state->connecting_count >= ts->minimum_unused)
    {
        return;
    }

    // Recovery waits for earlier reservations to settle and owns at most one trial.
    if (state->retry_base_ms != 0)
    {
        if (state->retry_timer != NULL || state->connecting_count != 0)
        {
            return;
        }

        const uint32_t delay = fastRandJittered32(state->retry_base_ms, state->retry_base_ms / 4U);
        state->retry_timer   = wtimerAddDeadline(getWorkerLoop(wid), reverseclientRetryTimerFired, delay);
        if (state->retry_timer != NULL)
        {
            weventSetUserData(state->retry_timer, t);
        }
        return;
    }

    while (state->connecting_count < kReverseClientMaxOpening &&
           state->unused_count + state->connecting_count < ts->minimum_unused)
    {
        ++state->connecting_count;
        if (sendWorkerMessageForceQueueWithCleanup(wid,
                                                   reverseclientBeginConnectMessageReceived,
                                                   reverseclientBeginConnectMessageCleanup,
                                                   t,
                                                   (void *) (uintptr_t) wid,
                                                   NULL) != kWorkerMessageSubmitAccepted)
        {
            return; // Cleanup already returned this reservation.
        }
    }
}

static void reverseclientInitialRefillCanceled(void *arg1, void *arg2, void *arg3,
                                               worker_message_cancel_reason_e reason)
{
    discard arg1;
    discard arg3;
    reverseclientReportQueueRefusal((wid_t) (uintptr_t) arg2, reason);
}

static void reverseclientInitialRefillReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard         arg2;
    discard         arg3;
    const worker_t *worker = worker_arg;
    reverseclientRefill(arg1, worker->wid);
}

void reverseclientQueueInitialRefill(tunnel_t *t, wid_t wid)
{
    const worker_message_submit_result_e result = sendWorkerMessageForceQueueWithCleanup(
        wid, reverseclientInitialRefillReceived, reverseclientInitialRefillCanceled, t, (void *) (uintptr_t) wid, NULL);
    discard result; /* Start never reserves another worker's slots. */
}
