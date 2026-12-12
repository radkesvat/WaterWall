#include "structure.h"

#include "loggers/network_logger.h"

void muxclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    muxclient_tstate_t *ts = tunnelGetState(t);
    if (UNLIKELY(wid >= ts->workers_count))
    {
        LOGF("MuxClient: invalid worker %d during quiescence", (int) wid);
        abortProgramNow(1);
    }
    muxDeferredClosesQuiesce(&ts->worker_states[wid].deferred_closes);
    if (ts->flow_control == kMuxCredit)
        muxCreditQuiesce(&ts->worker_states[wid].credit);
    local_idle_table_t *table        = ts->worker_states[wid].keepalive_table;
    if (table != NULL)
    {
        localidletableQuiesce(table);
    }
}

void muxclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    muxclientTunnelOnWorkerQuiesce(t, wid, context);
    muxclient_tstate_t *ts = tunnelGetState(t);
    while (ts->worker_states[wid].owned_parents != NULL)
    {
        muxclientHandleParentLoss(t, ts->worker_states[wid].owned_parents->l, true);
    }
    muxDeferredClosesStop(&ts->worker_states[wid].deferred_closes);
    local_idle_table_t *table = ts->worker_states[wid].keepalive_table;
    if (table != NULL)
    {
        if (UNLIKELY(localidletableGetItemCount(table) != 0))
        {
            LOGF("MuxClient: worker %u stopped with keepalive items", (unsigned int) wid);
            abortProgramNow(1);
        }
        localidletableDestroy(table);
        ts->worker_states[wid].keepalive_table = NULL;
    }
}
