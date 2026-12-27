#include "structure.h"

tunnel_t *kcpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(kcpserver_tstate_t), sizeof(kcpserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onLineCleanup = kcpserverCleanup;
    t->fnInitU       = &kcpserverTunnelUpstreamInit;
    t->fnFinishU     = &kcpserverTunnelUpstreamFinish;
    t->fnPayloadU    = &kcpserverTunnelUpstreamPayload;
    t->fnPauseU      = &kcpserverTunnelUpstreamPause;
    t->fnResumeU     = &kcpserverTunnelUpstreamResume;
    t->fnEstD        = &kcpserverTunnelDownstreamEst;
    t->fnPauseD      = &kcpserverTunnelDownstreamPause;
    t->fnResumeD     = &kcpserverTunnelDownstreamResume;
    t->fnFinishD     = &kcpserverTunnelDownstreamFinish;
    t->fnPayloadD    = &kcpserverTunnelDownstreamPayload;

    t->onQuiesceRequest = &kcpserverTunnelOnQuiesceRequest;
    t->onWorkerQuiesce  = &kcpserverTunnelOnWorkerQuiesce;
    t->onWorkerStop     = &kcpserverTunnelOnWorkerStop;
    t->onDestroy        = &kcpserverTunnelDestroy;

    kcpserver_tstate_t *ts = tunnelGetState(t);

    if (! kcpParseOptions(&ts->options, node))
    {
        tunnelDestroy(t);
        return NULL;
    }
    atomic_init(&ts->stopping, false);
    ts->workers_count = getWorkersCount();
    ts->workers       = memoryAllocateZero(sizeof(*ts->workers) * ts->workers_count);

    ikcp_allocator(&memoryAllocate, &memoryFree);

    return t;
}
