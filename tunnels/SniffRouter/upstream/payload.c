#include "structure.h"

#include "loggers/network_logger.h"

static void onSniffTimeout(void *context)
{
    sniffrouter_lstate_t *ls = context;
    tunnelCloseFrom(ls->router, ls->line);
}

static void waitForMoreInput(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, uint32_t timeout_ms)
{
    // This is a fixed deadline from the first incomplete delivery.
    if (timeout_ms == 0 || tunnelWakePending(&ls->sniff_timer))
        return;

    ls->router = t;
    ls->line   = l;
    if (! tunnelTimerArmDeadline(t, l, &ls->sniff_timer, timeout_ms, kTunnelWakeOrdinary, onSniffTimeout, ls))
    {
        LOGE("SniffRouter: could not arm classification deadline, closing line");
        tunnelCloseFrom(t, l);
    }
}

void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target)
{
    tunnelWakeCancel(&ls->sniff_timer);
    ls->committed = true;
    if (! routerinputReplay(&ls->input, t, l, target != NULL ? target : t->next))
        return;
    // A configured target remains a routing decision even when it names next.
    if (target == NULL)
        tunnelMakeTransparent(t, l);
}

input_result_t sniffrouterTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);
    if (ls->committed)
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
