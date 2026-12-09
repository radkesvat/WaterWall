#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    if (ts->waiting_lines[wid] != NULL)
    {
        localidletableQuiesce(ts->waiting_lines[wid]);
    }
}

void preconnectserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    preconnectserver_tstate_t *ts    = tunnelGetState(t);
    local_idle_table_t        *table = ts->waiting_lines[wid];
    if (table != NULL)
    {
        /* Waiting lines are borrowed. Detach their deadlines and let the
         * owners' normal drains close them, regardless of drain order. */
        localidletableDrainItems(table);
        localidletableDestroy(table);
        ts->waiting_lines[wid] = NULL;
    }
}

void preconnectserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        if (UNLIKELY(ts->waiting_lines[wid] != NULL))
        {
            LOGF("PreConnectServer: stop observed an undrained waiting table on worker %d", (int) wid);
            abortProgramNow(1);
        }
    }
}
