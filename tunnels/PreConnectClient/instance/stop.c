#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_tstate_t      *ts   = tunnelGetState(t);
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    wtimerDeleteAndClear(&pool->refill.retry_timer);
    if (pool->unused_spares != NULL)
    {
        localidletableQuiesce(pool->unused_spares);
    }
}

void preconnectclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));

    preconnectclient_tstate_t      *ts   = tunnelGetState(t);
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    while (! list_empty(&pool->owned_spares))
    {
        preconnectclient_spare_t *spare = list_first_entry(&pool->owned_spares, preconnectclient_spare_t, owned_entry);
        preconnectclientCloseSpare(spare, kPreConnectClientCloseInternal);
    }
    if (pool->unused_spares != NULL)
    {
        assert(localidletableGetItemCount(pool->unused_spares) == 0);
        localidletableDestroy(pool->unused_spares);
        pool->unused_spares = NULL;
    }
    if (UNLIKELY(pool->refill.retry_timer != NULL || pool->refill.connecting_count != 0 ||
                 pool->refill.unused_count != 0))
    {
        LOGF("PreConnectClient: worker %d stopped with %u connecting, %u ready and retry_pending=%d",
             (int) wid,
             (unsigned int) pool->refill.connecting_count,
             (unsigned int) pool->refill.unused_count,
             (int) (pool->refill.retry_timer != NULL));
        abortProgramNow(1);
    }
}

void preconnectclientTunnelOnStop(tunnel_t *t)
{
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); wid++)
    {
        const preconnectclient_worker_pool_t *pool = &ts->workers[wid];
        if (UNLIKELY(! list_empty(&pool->owned_spares) || ! list_empty(&pool->ready_spares) || pool->unused_spares))
        {
            LOGF("PreConnectClient: stop observed an undrained spare line on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }
}
