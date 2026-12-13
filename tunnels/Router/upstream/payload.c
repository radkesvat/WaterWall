#include "structure.h"

#include "loggers/network_logger.h"

void routerCommitRoute(tunnel_t *t, line_t *l, router_lstate_t *ls, router_match_t match)
{
    const uint8_t transport = addresscontextChooseTransport(ls->network_offer & kAddressContextTransportBoth,
                                                            match.eligible_networks & kAddressContextTransportBoth);
    if (transport != 0)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(l), transport);

    sbuf_t        *first = routerinputDetachFirst(&ls->input);
    buffer_pool_t *pool  = first == NULL ? NULL : lineGetBufferPool(l);

    lineRef(l);
    ls->selected  = match.target != NULL ? match.target : t->next;
    ls->replaying = true;
    tunnelUpStreamInit(ls->selected, l);

    if (lineIsAlive(l) && ls->replaying && ls->pending_pause)
        routerTunnelUpStreamPause(t, l);

    // Keep reentrant input behind the classified bytes until every handoff
    // returns. Finish can retire Router while the borrowed line survives.
    while (lineIsAlive(l) && ls->replaying)
    {
        sbuf_t *out = first != NULL ? first : routerinputTake(&ls->input);
        first       = NULL;
        if (out == NULL)
        {
            ls->replaying = false;
            if (ls->selected == t->next)
            {
                routerLinestateDestroy(l, ls);
                tunnelBypassLine(t, l);
            }
            break;
        }
        tunnelUpStreamPayload(ls->selected, l, out);
    }

    if (first != NULL)
        bufferpoolReuseBuffer(pool, first);
    lineUnref(l);
}

void routerTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    router_lstate_t *ls = lineGetState(l, t);
    if (ls->selected != NULL && ! ls->replaying)
    {
        tunnelUpStreamPayload(ls->selected, l, buf);
        return;
    }

    const sbuf_t *view = routerinputSubmit(&ls->input, l, buf, ls->preserve_deliveries, ls->replaying, "Router");
    if (view == NULL)
    {
        // Finish an initialized branch first. The previous side owns the line.
        if (lineCallWithRef(l, routerTunnelUpStreamFinish, t))
            tunnelPrevDownStreamFinish(t, l);
        return;
    }
    if (ls->replaying)
        return;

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
        routerLinestateDestroy(l, ls);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }

    routerCommitRoute(t, l, ls, match);
}
