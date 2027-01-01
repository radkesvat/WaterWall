#include "structure.h"

tunnel_t *kcpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(kcpclient_tstate_t), sizeof(kcpclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onProtocolProgress = kcpclientProtocolProgress;
    t->onLineCleanup = kcpclientCleanup;
    t->fnInitU       = &kcpclientTunnelUpstreamInit;
    t->fnFinishU     = &kcpclientTunnelUpstreamFinish;
    t->fnPayloadU    = &kcpclientTunnelUpstreamPayload;
    t->fnEstD        = &kcpclientTunnelDownstreamEst;
    t->fnFinishD     = &kcpclientTunnelDownstreamFinish;
    t->fnPayloadD    = &kcpclientTunnelDownstreamPayload;

    t->onQuiesceRequest = &kcpclientTunnelOnQuiesceRequest;

    kcpclient_tstate_t *ts = tunnelGetState(t);

    if (! kcpParseOptions(&ts->options, node))
    {
        tunnelDestroy(t);
        return NULL;
    }
    atomic_init(&ts->stopping, false);
    ts->workers_count  = getWorkersCount();
    ts->sessions       = memoryAllocateZero(sizeof(*ts->sessions) * ts->workers_count);
    t->onWorkerQuiesce = kcpclientTunnelOnWorkerQuiesce;
    t->onWorkerStop    = kcpclientTunnelOnWorkerStop;
    t->onDestroy       = kcpclientTunnelDestroy;

    ikcp_allocator(&memoryAllocate, &memoryFree);

    t->separate_input_lines = true;
    t->startup.copies_destination = true;
    return t;
}
