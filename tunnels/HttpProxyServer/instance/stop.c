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
