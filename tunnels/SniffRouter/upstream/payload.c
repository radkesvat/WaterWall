#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

static void onSniffTimeout(wtimer_t *timer)
{
    sniffrouter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls->sniff_timer == timer && ls->route_kind == kSniffRouteUndecided);
    ls->sniff_timer = NULL;
    if (tunnelDispatchAdmitCallback(ls->waiting.line, ls->waiting.router))
        tunnelCloseFrom(ls->waiting.router, ls->waiting.line);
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
        tunnelCloseFrom(t, l);
        return;
    }
    ls->waiting.router = t;
    ls->waiting.line   = l;
    weventSetUserData(ls->sniff_timer, ls);
}

void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target)
{
    wtimerDeleteAndClear(&ls->sniff_timer);
    ls->selected_target = target;
    ls->route_kind      = target != NULL ? kSniffRouteTarget : kSniffRouteDefault;
    if (! routerinputReplay(&ls->input, t, l, target != NULL ? target : t->next))
        return;
    // A configured target remains a routing decision even when it names next.
    if (target == NULL)
        tunnelMakeTransparent(t, l);
}

input_result_t sniffrouterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);
    if (ls->route_kind != kSniffRouteUndecided)
    {
        inputForward(incoming);
        return kInputReady;
    }

    const sbuf_read_view_t view = routerinputInspect(&ls->input, l, incoming, "SniffRouter");
    if (! view.data)
    {
        if (! l->aborting)
            tunnelCloseFrom(t, l);
        return kInputReady;
    }

    const sniffrouter_tstate_t *ts    = tunnelGetState(t);
    const sniffrouter_match_t   match = sniffrouterClassify(ts, view.data, view.length);
    if (match.result == kSniffClassifyNeedMore)
    {
        waitForMoreInput(t, l, ls, ts->sniff_timeout_ms);
        return kInputReady;
    }

    sniffrouterCommitRoute(t, l, ls, match.target);
    return kInputReady;
}
