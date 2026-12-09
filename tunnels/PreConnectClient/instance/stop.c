#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    preconnectclientCancelRetry(box);
    if (box->unused_spares != NULL)
    {
        localidletableQuiesce(box->unused_spares);
    }
}

void preconnectclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    while (box->owned_spares != NULL)
    {
        preconnectclientCloseSpare(box->owned_spares, kPreConnectClientCloseInternal);
    }
    if (box->unused_spares != NULL)
    {
        assert(localidletableGetItemCount(box->unused_spares) == 0);
        localidletableDestroy(box->unused_spares);
        box->unused_spares = NULL;
    }
    if (UNLIKELY(box->retry_timer != NULL || box->connecting_count != 0 || box->ready_count != 0))
    {
        LOGF("PreConnectClient: worker %d stopped with %u connecting, %u ready and retry_pending=%d",
             (int) wid,
             (unsigned int) box->connecting_count,
             (unsigned int) box->ready_count,
             (int) (box->retry_timer != NULL));
        abortProgramNow(1);
    }
}

void preconnectclientTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); wid++)
    {
        if (UNLIKELY(ts->threadlocal_pool[wid].owned_spares != NULL || ts->threadlocal_pool[wid].unused_spares != NULL))
        {
            LOGF("PreConnectClient: stop observed an undrained spare line on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }
}
