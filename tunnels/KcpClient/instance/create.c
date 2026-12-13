#include "structure.h"

tunnel_t *kcpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(kcpclient_tstate_t), sizeof(kcpclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &kcpclientTunnelUpStreamInit;
    t->fnFinU     = &kcpclientTunnelUpStreamFinish;
    t->fnPayloadU = &kcpclientTunnelUpStreamPayload;
    t->fnPauseU   = &kcpclientTunnelUpStreamPause;
    t->fnResumeU  = &kcpclientTunnelUpStreamResume;
    t->fnEstD     = &kcpclientTunnelDownStreamEst;
    t->fnFinD     = &kcpclientTunnelDownStreamFinish;
    t->fnPayloadD = &kcpclientTunnelDownStreamPayload;
    t->fnPauseD   = &kcpclientTunnelDownStreamPause;
    t->fnResumeD  = &kcpclientTunnelDownStreamResume;

    t->onQuiesceRequest = &kcpclientTunnelOnQuiesceRequest;

    kcpclient_tstate_t *ts = tunnelGetState(t);

    if (! kcpParseOptions(&ts->options, node))
    {
        tunnelDestroy(t);
        return NULL;
    }
    atomic_init(&ts->stopping, false);
    ts->workers_count  = getWorkersCount();
    ts->workers        = memoryAllocateZero(sizeof(*ts->workers) * ts->workers_count);
    t->onWorkerQuiesce = kcpclientTunnelOnWorkerQuiesce;
    t->onWorkerStop    = kcpclientTunnelOnWorkerStop;
    t->onDestroy       = kcpclientTunnelDestroy;

    ikcp_allocator(&memoryAllocate, &memoryFree);

    return t;
}
