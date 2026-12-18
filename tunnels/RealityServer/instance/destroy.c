#include "structure.h"

#include "loggers/network_logger.h"

void realityserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                 context;
    realityserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    ts->workers[wid].quiescing = true;
}

void realityserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    realityserverTunnelOnWorkerQuiesce(t, wid, context);
    realityserver_tstate_t *ts     = tunnelGetState(t);
    realityserver_worker_t *worker = &ts->workers[wid];
    /* Queued handoffs have settled before Stop. Detach first so a visitor
     * callback cannot retire the same association a second time. */
    while (worker->visitors != NULL)
    {
        line_t *frontend = worker->visitors->peer;
        assert(frontend != NULL);
        lineRef(frontend);
        realityserverRetireVisitor(t, frontend);
        if (lineCanStartWork(frontend, t))
            realityserverCloseLineBidirectional(t, frontend);
        lineUnref(frontend);
    }
}

void realityserverTunnelstateDestroy(realityserver_tstate_t *ts)
{
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        if (UNLIKELY(ts->workers[wid].visitors != NULL))
        {
            LOGF("RealityServer: owned visitors remain at destruction");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->workers);
    memoryZero(ts->root_key, sizeof(ts->root_key));
    memoryZeroAligned32(ts, tunnelGetCorrectAlignedStateSize(sizeof(*ts)));
}

void realityserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserverTunnelstateDestroy(ts);
    tunnelDestroy(t);
}
