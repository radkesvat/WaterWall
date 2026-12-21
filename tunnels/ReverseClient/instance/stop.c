#include "structure.h"

#include "loggers/network_logger.h"

void reverseclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    reverseclient_tstate_t       *ts     = tunnelGetState(t);
    reverseclient_worker_state_t *worker = &ts->workers[wid];
    worker->stopping                     = true;
    tunnelCancelFeedback(&worker->open_feedback);
    wtimerDeleteAndClear(&worker->retry_timer);
    for (reverseclient_pair_t *pair = worker->owned_pairs; pair; pair = pair->next)
    {
        discard wloopDeferCancel(getWorkerLoop(wid), &pair->wake);
        tunnelCancelFeedback(&pair->delivery);
        closeDrainCancelTimer(&pair->drain);
    }
    if (worker->spare_deadlines != NULL)
    {
        localidletableQuiesce(worker->spare_deadlines);
    }
}

void reverseclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    reverseclient_tstate_t       *ts     = tunnelGetState(t);
    reverseclient_worker_state_t *worker = &ts->workers[wid];
    if (worker->spare_deadlines != NULL)
    {
        localidletableDrainItems(worker->spare_deadlines);
    }
    // Active pairs leave the deadline index but remain in the owner registry.
    while (worker->owned_pairs != NULL)
    {
        reverseclientClosePair(worker->owned_pairs, kReverseClientCloseInternal);
    }
    if (worker->spare_deadlines != NULL)
    {
        localidletableDestroy(worker->spare_deadlines);
        worker->spare_deadlines = NULL;
    }
    if (UNLIKELY(worker->connecting_count != 0 || worker->unused_count != 0 || worker->retry_timer != NULL ||
                 tunnelFeedbackPending(&worker->open_feedback)))
    {
        LOGF("ReverseClient: worker %d stopped with %u connecting, %u unused and retry_pending=%d",
             (int) wid,
             worker->connecting_count,
             worker->unused_count,
             (int) (worker->retry_timer != NULL));
        abortProgramNow(1);
    }
}

void reverseclientVerifyDrained(const reverseclient_tstate_t *ts)
{
    for (wid_t wid = 0; wid < getWorkersCount(); wid++)
    {
        const reverseclient_worker_state_t *worker = &ts->workers[wid];
        if (UNLIKELY(worker->owned_pairs != NULL || worker->spare_deadlines != NULL || worker->retry_timer != NULL))
        {
            LOGF("ReverseClient: undrained connection pool on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }
    if (UNLIKELY(atomicLoadU32Relaxed(&ts->active_pairs) != 0))
    {
        LOGF("ReverseClient: stop observed %u active reverse pair reservation(s)",
             atomicLoadU32Relaxed(&ts->active_pairs));
        abortProgramNow(1);
    }
}

void reverseclientTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard context;
    reverseclientVerifyDrained(tunnelGetState(t));
}
