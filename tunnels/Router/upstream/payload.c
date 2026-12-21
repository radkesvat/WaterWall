#include "structure.h"

#include "loggers/network_logger.h"

void routerCommitRoute(tunnel_t *t, line_t *l, router_lstate_t *ls, router_match_t match)
{
    const uint8_t transport = addresscontextChooseTransport(ls->network_offer & kAddressContextTransportBoth,
                                                            match.eligible_networks & kAddressContextTransportBoth);
    if (transport != 0)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(l), transport);

    ls->selected = match.target != NULL ? match.target : t->next;
    routerinputReplay(&ls->input, t, l, ls->selected, ls->preserve_deliveries);
    if (ls->selected == t->next)
        tunnelMakeTransparent(t, l, routerCleanup);
}

void routerTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    router_lstate_t *ls = lineGetState(l, t);
    if (ls->selected != NULL)
    {
        tunnelUpstreamPayload(ls->selected, l, buf);
        return;
    }

    const sbuf_t *view = routerinputSubmit(&ls->input, l, buf, ls->preserve_deliveries, "Router");
    if (view == NULL)
    {
        tunnelCloseFrom(t, l, routerCleanup);
        return;
    }

    router_tstate_t   *ts   = tunnelGetState(t);
    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = l,
        .line_state   = ls,
        .payload      = sbufGetRawPtr(view),
        .payload_len  = (uint32_t) sbufGetLength(view),
    };
    const router_match_t match = routerClassify(ts, &mctx);
    if (match.result == kRouterClassifyNeedMore)
        return;

    if (match.result == kRouterClassifyError)
    {
        LOGE("Router: rule evaluation failed at runtime, closing this line");
        tunnelCloseFrom(t, l, routerCleanup);
        return;
    }

    routerCommitRoute(t, l, ls, match);
}
