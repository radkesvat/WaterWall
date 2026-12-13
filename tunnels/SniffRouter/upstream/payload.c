#include "structure.h"

#include "loggers/network_logger.h"

static void closePendingRoute(tunnel_t *t, line_t *l)
{
    // Finish the branch only if Init has started. The previous side owns the line.
    lineRef(l);
    sniffrouterTunnelUpStreamFinish(t, l);
    if (lineIsAlive(l))
        tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}

static void onSniffTimeout(wtimer_t *timer)
{
    sniffrouter_lstate_t *ls = weventGetUserdata(timer);
    assert(ls->sniff_timer == timer && ls->route_kind == kSniffRouteUndecided);
    ls->sniff_timer = NULL;
    closePendingRoute(ls->waiting.router, ls->waiting.line);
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
        closePendingRoute(t, l);
        return;
    }
    ls->waiting.router = t;
    ls->waiting.line   = l;
    weventSetUserData(ls->sniff_timer, ls);
}

static void forwardSelectedPayload(tunnel_t *t, line_t *l, const sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    if (ls->route_kind == kSniffRouteTarget)
        tunnelUpStreamPayload(ls->selected_target, l, buf);
    else
        tunnelNextUpStreamPayload(t, l, buf);
}

void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target)
{
    sbuf_t        *first = routerinputDetachFirst(&ls->input);
    buffer_pool_t *pool  = first == NULL ? NULL : lineGetBufferPool(l);
    lineRef(l);
    wtimerDeleteAndClear(&ls->sniff_timer);
    ls->selected_target = target;
    ls->route_kind      = target != NULL ? kSniffRouteTarget : kSniffRouteDefault;
    ls->replaying       = true;

    if (target != NULL)
        tunnelUpStreamInit(target, l);
    else
        tunnelNextUpStreamInit(t, l);

    if (lineIsAlive(l) && ls->replaying && ls->pending_pause)
        sniffrouterTunnelUpStreamPause(t, l);

    // Keep nested input behind the classified stream batch or original datagrams.
    // Finish can retire this slot while the owner's line is still alive.
    while (lineIsAlive(l) && ls->replaying)
    {
        sbuf_t *out = first != NULL ? first : routerinputTake(&ls->input);
        first       = NULL;
        if (out == NULL)
        {
            ls->replaying = false;
            if (ls->route_kind == kSniffRouteDefault)
            {
                sniffrouterLinestateDestroy(l, ls);
                tunnelBypassLine(t, l);
            }
            break;
        }
        forwardSelectedPayload(t, l, ls, out);
    }

    if (first != NULL)
        bufferpoolReuseBuffer(pool, first);
    lineUnref(l);
}

void sniffrouterTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);
    if (ls->route_kind != kSniffRouteUndecided && ! ls->replaying)
    {
        forwardSelectedPayload(t, l, ls, buf);
        return;
    }

    const sbuf_t *view = routerinputSubmit(&ls->input, l, buf, ls->datagram_input, ls->replaying, "SniffRouter");
    if (view == NULL)
    {
        closePendingRoute(t, l);
        return;
    }
    if (ls->replaying)
        return;

    const sniffrouter_tstate_t *ts    = tunnelGetState(t);
    const sniffrouter_match_t   match = sniffrouterClassify(ts, sbufGetRawPtr(view), sbufGetLength(view));
    if (match.result == kSniffClassifyNeedMore)
    {
        waitForMoreInput(t, l, ls, ts->sniff_timeout_ms);
        return;
    }

    sniffrouterCommitRoute(t, l, ls, match.target);
}
