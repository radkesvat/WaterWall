#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

void preconnectclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    preconnectclientCancelRetry(&ts->threadlocal_pool[wid]);
}

void preconnectclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    preconnectclient_tstate_t *ts = tunnelGetState(t);
    if (ts->unused_spares != NULL)
    {
        idletableDrainWorkerItems(ts->unused_spares, wid);
    }

    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    while (box->owned_spares != NULL)
    {
        preconnectclientCloseSpare(box->owned_spares, kPreConnectClientCloseInternal);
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
        if (UNLIKELY(ts->threadlocal_pool[wid].owned_spares != NULL))
        {
            LOGF("PreConnectClient: stop observed an undrained spare line on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }
    if (ts->unused_spares != NULL)
    {
        idletableDestroy(ts->unused_spares);
        ts->unused_spares = NULL;
    }
}
