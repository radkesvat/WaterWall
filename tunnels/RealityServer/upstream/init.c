#include "../../Internals/paired_pressure.h"
#include "structure.h"

void realityserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportTcp);

    realityserver_tstate_t *ts = tunnelGetState(t);
    realityserver_lstate_t *ls = lineGetState(l, t);

    const wid_t             wid    = lineGetWID(l);
    realityserver_worker_t *worker = &ts->workers[wid];
    if (worker->quiescing)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    realityserverLinestateInitialize(ls, lineGetBufferPool(l));
    ls->owner                 = t;
    ls->line                  = l;
    ls->destination_init_sent = true;
    lineMarkFallback(l);

    /* Keep the frontend's normal next edge unused until authentication.
     * The visitor inherits the exact route, including any observed name
     * on a numeric destination. Only its own creator starts attached. */
    line_t *visitor = lineCreateForTunnel(t, wid);
    lineCopyIngressContext(visitor, l);
    *lineGetDestinationAddressContext(visitor) = addresscontextSnapshot(destination);
    const line_mark_t *mark                    = lineGetMark(l);
    if (mark != NULL)
        lineSetMark(visitor, mark);
    if (linePrefersOrdinaryReadUpstream(l))
        linePreferOrdinaryReadUpstream(visitor);
    if (linePrefersOrdinaryReadDownstream(l))
        linePreferOrdinaryReadDownstream(visitor);
    if (lineHasPeerWriteShutdown(l))
        lineMarkPeerWriteShutdown(visitor);
    lineMarkFallback(visitor);

    realityserver_lstate_t *cover = lineGetState(visitor, t);
    cover->owner                  = t;
    cover->line                   = visitor;
    cover->peer                   = l;
    ls->peer                      = visitor;
    cover->visitor_link           = &worker->visitors;
    cover->visitor_next           = worker->visitors;
    if (cover->visitor_next != NULL)
        cover->visitor_next->visitor_link = &cover->visitor_next;
    worker->visitors = cover;

    tunnelSelectUpstreamInit(t, visitor, ts->destination_tunnel);
    pairedPressureStart(t, l, visitor);
}
