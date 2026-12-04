#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

void preconnectserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));

    /* Waiting lines are borrowed: drop only their deadlines here and leave the
     * lines to their owners' drains. */
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    if (ts->waiting_lines != NULL)
    {
        idletableDrainWorkerItems(ts->waiting_lines, wid);
    }
}

void preconnectserverTunnelOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                    context;
    preconnectserver_tstate_t *ts = tunnelGetState(t);
    if (ts->waiting_lines != NULL)
    {
        idletableDestroy(ts->waiting_lines);
        ts->waiting_lines = NULL;
    }
}
