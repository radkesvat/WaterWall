#include "structure.h"

tunnel_t *kcpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(kcpserver_tstate_t), sizeof(kcpserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &kcpserverTunnelUpStreamInit;
    t->fnFinU     = &kcpserverTunnelUpStreamFinish;
    t->fnPayloadU = &kcpserverTunnelUpStreamPayload;
    t->fnPauseU   = &kcpserverTunnelUpStreamPause;
    t->fnResumeU  = &kcpserverTunnelUpStreamResume;
    t->fnEstU     = &kcpserverTunnelUpStreamEst;
    t->fnEstD     = &kcpserverTunnelDownStreamEst;
    t->fnPauseD   = &kcpserverTunnelDownStreamPause;
    t->fnResumeD  = &kcpserverTunnelDownStreamResume;
    t->fnFinD     = &kcpserverTunnelDownStreamFinish;
    t->fnPayloadD = &kcpserverTunnelDownStreamPayload;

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
