#include "internal.h"

void httpproxyserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    assert(currentThreadOwnsWorker(wid));
    hps_tstate_t *ts = tunnelGetState(t);
    hps_worker_t *w  = &ts->workers[wid];
    w->quiescing     = true;
    while (w->timers)
        hpsDetachTimer(w->timers);
}

void httpproxyserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    httpproxyserverTunnelOnWorkerQuiesce(t, wid, context);
    hps_tstate_t *ts = tunnelGetState(t);
    while (ts->workers[wid].children)
    {
        hps_lstate_t *ls = ts->workers[wid].children;
        /* Settle this exact slot, even if a newer request replaced it.
         * The borrowed client remains available for its owner's Finish. */
        tunnelCloseFrom(t, ls->line, hpsCleanupChild);
    }
}
