#include "structure.h"

#include "loggers/network_logger.h"

static void onSniffTimeout(wtimer_t *timer)
{
    sniffrouter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls->sniff_timer == timer && ls->route_kind == kSniffRouteUndecided);
    ls->sniff_timer = NULL;
    if (lineCanStartWork(ls->waiting.line, ls->waiting.router))
        tunnelCloseFrom(ls->waiting.router, ls->waiting.line, sniffrouterCleanup);
}

static void waitForMoreInput(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, uint32_t timeout_ms)
{
    // This is a fixed deadline from the first incomplete delivery.
    if (timeout_ms == 0 || ls->sniff_timer != NULL)
        return;

    ls->sniff_timer = wtimerAddDeadline(getWorkerLoop(lineGetWID(l)), onSniffTimeout, timeout_ms);
    if (ls->sniff_timer == NULL)
    {
        LOGE("SniffRouter: could not arm classification deadline, closing line");
        tunnelCloseFrom(t, l, sniffrouterCleanup);
        return;
    }
    ls->waiting.router = t;
    ls->waiting.line   = l;
    weventSetUserData(ls->sniff_timer, ls);
}

static void forwardSelectedPayload(tunnel_t *t, line_t *l, const sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    if (ls->route_kind == kSniffRouteTarget)
        tunnelUpstreamPayload(ls->selected_target, l, buf);
    else
        tunnelNextUpstreamPayload(t, l, buf);
}

void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target)
{
    wtimerDeleteAndClear(&ls->sniff_timer);
    ls->selected_target = target;
    ls->route_kind      = target != NULL ? kSniffRouteTarget : kSniffRouteDefault;
    routerinputReplay(&ls->input, t, l, target != NULL ? target : t->next, ls->datagram_input);
    // A configured target remains a routing decision even when it names next.
    if (target == NULL)
        tunnelMakeTransparent(t, l, sniffrouterCleanup);
}

void sniffrouterTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);
    if (ls->route_kind != kSniffRouteUndecided)
    {
        forwardSelectedPayload(t, l, ls, buf);
        return;
    }

    const sbuf_t *view = routerinputSubmit(&ls->input, l, buf, ls->datagram_input, "SniffRouter");
    if (view == NULL)
    {
        tunnelCloseFrom(t, l, sniffrouterCleanup);
        return;
    }

    const sniffrouter_tstate_t *ts    = tunnelGetState(t);
    const sniffrouter_match_t   match = sniffrouterClassify(ts, sbufGetRawPtr(view), sbufGetLength(view));
    if (match.result == kSniffClassifyNeedMore)
    {
        waitForMoreInput(t, l, ls, ts->sniff_timeout_ms);
        return;
    }

    sniffrouterCommitRoute(t, l, ls, match.target);
}
