#include "structure.h"

#include "loggers/network_logger.h"

void kcpclientTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpclient_tstate_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

void kcpclientTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    assert(wloopIsQuiescing(getWorkerLoop(wid)));
    for (kcpclient_session_t *s = ts->sessions[wid]; s != NULL; s = s->next)
        kcpSessionDisarmTimer(s->engine);
}

void kcpclientTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    while (ts->sessions[wid] != NULL)
        kcpSessionAbort(ts->sessions[wid]->engine, kKcpAborted);
}

void kcpclientTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpclient_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        if (UNLIKELY(ts->sessions[wid] != NULL))
        {
            LOGF("KcpClient: owned transports remain at destruction");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->sessions);
    tunnelDestroy(t);
}
