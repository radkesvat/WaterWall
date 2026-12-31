#include "../../Internals/spare_refill.h"
#include "structure.h"

void preconnectclientReportQueueRefusal(wid_t wid, worker_message_cancel_reason_e reason)
{
    // An application can always open directly and request another refill.
    if (reason == kWorkerMessageCancelEnqueueFailure)
        LOGW("PreConnectClient: could not schedule a spare open on worker %u", (unsigned) wid);
}

void preconnectclientRefill(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    spareRefill(&ts->workers[wid].refill, wid, ts->minimum_unused);
}

static void preconnectclientRefillMessageReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t *worker = worker_arg;
    discard   arg2;
    discard   arg3;
    preconnectclientRefill((tunnel_t *) arg1, worker->wid);
}

void preconnectclientRequestRefillOnWorker(tunnel_t *t, wid_t wid)
{
    if (sendWorkerMessageForceQueueWithCleanup(wid, preconnectclientRefillMessageReceived, NULL, t, NULL, NULL) !=
        kWorkerMessageSubmitAccepted)
    {
        LOGD("PreConnectClient: initial spare opens were not scheduled on worker %u", (unsigned int) wid);
    }
}
