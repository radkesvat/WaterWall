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
    discard             context;
    muxclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    muxclient_worker_state_t *worker = &ts->worker_states[wid];
    // Dispatcher drain has settled queued work. Stop retires each remaining
    // owned carrier synchronously, including idle and unselectable ones.
    while (worker->owned_parents)
        tunnelFailLine(t, worker->owned_parents->l);
    muxDeferredClosesStop(&worker->deferred_closes);
    local_idle_table_t *table = worker->keepalive_table;
    if (table != NULL)
    {
        if (UNLIKELY(localidletableGetItemCount(table) != 0))
        {
            LOGF("MuxClient: worker %u stopped with keepalive items", (unsigned int) wid);
            abortProgramNow(1);
        }
        localidletableDestroy(table);
        worker->keepalive_table = NULL;
    }
}
