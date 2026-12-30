#include "structure.h"

#include "loggers/network_logger.h"

void routerCommitRoute(tunnel_t *t, line_t *l, router_lstate_t *ls, router_match_t match)
{
    const uint8_t transport = addresscontextChooseTransport(ls->network_offer & kAddressContextTransportBoth,
                                                            match.eligible_networks & kAddressContextTransportBoth);
    if (transport != 0)
    {
        lineResolveInputTransport(t, l, transport);
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(l), transport);
    }

    tunnel_t *entry = match.target != NULL ? match.target : t->next;
    ls->committed   = true;
    if (transport == kAddressContextTransportTcp)
        tunnelSetOpenFailureRole(t, l, kOpenFailureRelay);
    if (! routerinputReplay(&ls->input, t, l, entry))
        return;
    if (entry == t->next)
        tunnelMakeTransparent(t, l);
}

input_result_t routerTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    router_lstate_t *ls = lineGetState(l, t);
    if (ls->committed)
    {
        inputForward(incoming);
        return kInputReady;
    }

    const sbuf_read_view_t view = routerinputInspect(&ls->input, l, incoming, "Router");
    if (! view.data)
    {
        if (! l->aborting)
            tunnelCloseFrom(t, l);
        return kInputReady;
    }

    router_tstate_t   *ts   = tunnelGetState(t);
    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = l,
        .line_state   = ls,
        .payload      = view.data,
        .payload_len  = (uint32_t) view.length,
    };
    const router_match_t match = routerClassify(ts, &mctx);
    if (match.result == kRouterClassifyNeedMore)
        return kInputReady;

    if (match.result == kRouterClassifyError)
    {
        LOGE("Router: rule evaluation failed at runtime, closing this line");
        tunnelCloseFrom(t, l);
        return kInputReady;
    }

    routerCommitRoute(t, l, ls, match);
    return kInputReady;
}
