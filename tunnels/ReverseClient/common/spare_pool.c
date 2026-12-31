#include "../../Internals/spare_refill.h"
#include "structure.h"

void reverseclientReportQueueRefusal(wid_t wid, worker_message_cancel_reason_e reason)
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

void reverseclientRefill(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];
    if (! state->stopping)
        spareRefill(&state->refill, wid, ts->minimum_unused);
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
