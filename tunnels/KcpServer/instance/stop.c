#include "structure.h"

#include "loggers/network_logger.h"

void kcpserverTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpserver_tstate_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

void kcpserverTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    assert(wloopIsQuiescing(getWorkerLoop(wid)));
    // WW has already canceled the pending challenge and all session continuations.
    for (kcpserver_carrier_t *carrier = ts->carriers[wid]; carrier != NULL; carrier = carrier->next)
    {
        for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
            kcpSessionDisarmTimer(session->engine);
    }
}

void kcpserverTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpserver_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    while (ts->carriers[wid] != NULL)
        kcpserverCarrierClose(ts->carriers[wid], true);
}

void kcpserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    kcpserver_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        if (UNLIKELY(ts->carriers[wid] != NULL))
        {
            LOGF("KcpServer: session/carrier roots remain at destruction");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->carriers);
    tunnelDestroy(t);
}
