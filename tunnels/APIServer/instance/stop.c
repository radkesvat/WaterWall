#include "APIServer/structure.h"

void apiserverOnQuiesceRequest(tunnel_t *t)
{
    apiserver_tstate_t *ts = tunnelGetState(t);
    atomicStore(&ts->stopping, true);
    nodeApiDomainClose(ts->domain);
    nodeApiDomainClose(ts->unauthenticated_domain);
}

void apiserverOnWorkerQuiesce(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    apiserver_tstate_t *ts = tunnelGetState(t);
    for (apiserver_lstate_t *ls = ts->sessions[wid]; ls; ls = ls->next)
        apiserverAbandonJob(ls);
}
