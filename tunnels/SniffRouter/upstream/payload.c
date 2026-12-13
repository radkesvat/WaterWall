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

static bool bufferStream(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    buffer_pool_t *pool     = lineGetBufferPool(l);
    const size_t   queued   = ls->pending == NULL ? 0 : sbufGetLength(ls->pending);
    const size_t   incoming = sbufGetLength(buf);
    if (ls->replaying && incoming > kSniffRouterMaxReplayBytes - queued)
    {
        LOGE("SniffRouter: initial replay backlog limit exceeded (pending_bytes=%zu, incoming_bytes=%zu, "
             "limit_bytes=%u)",
             queued,
             incoming,
             (unsigned) kSniffRouterMaxReplayBytes);
        lineReuseBuffer(l, buf);
        closePendingRoute(t, l);
        return false;
    }

    // The classified batch can exceed the sniff window when a complete header arrives.
    size_t capacity;
    if (ls->pending != NULL && incoming > sbufGetTailroom(ls->pending) &&
        ! sbufTryComputeCapacity((uint64_t) queued + incoming, sbufGetInitialHeadroom(ls->pending), &capacity))
    {
        LOGE("SniffRouter: accumulated input exceeds buffer capacity");
        lineReuseBuffer(l, buf);
        closePendingRoute(t, l);
        return false;
    }

    buf         = sbufEnsureOrdinary(pool, buf);
    ls->pending = ls->pending == NULL ? buf : sbufAppendMerge(pool, ls->pending, buf);
    return true;
}

// The returned view borrows the queue's actual entry, including after Debug replacement.
static const sbuf_t *queueDatagram(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    buf                        = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    const size_t bytes         = sbufGetLength(buf);
    const size_t charge        = sbufGetQueueCharge(buf);
    const size_t queued_bytes  = bufferqueueGetLength(&ls->datagrams);
    const size_t queued_charge = bufferqueueGetCharge(&ls->datagrams);
    const size_t count         = bufferqueueGetEntryCount(&ls->datagrams);
    const bool exceeds_bytes = bytes > kSniffRouterMaxReplayBytes || queued_bytes > kSniffRouterMaxReplayBytes - bytes;
    const bool exceeds_charge =
        charge > kSniffRouterMaxDatagramCharge || queued_charge > kSniffRouterMaxDatagramCharge - charge;
    if (exceeds_bytes || exceeds_charge || count >= kSniffRouterMaxDatagrams)
    {
        const char *reason = exceeds_bytes ? "byte" : exceeds_charge ? "storage charge" : "count";
        LOGE("SniffRouter: closing connection: pending datagram %s limit exceeded "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u, queued_datagrams=%zu, datagram_limit=%u)",
             reason,
             queued_bytes,
             bytes,
             (unsigned) kSniffRouterMaxReplayBytes,
             queued_charge,
             charge,
             (unsigned) kSniffRouterMaxDatagramCharge,
             count,
             (unsigned) kSniffRouterMaxDatagrams);
        lineReuseBuffer(l, buf);
        closePendingRoute(t, l);
        return NULL;
    }
    return bufferqueuePushBack(&ls->datagrams, buf);
}

static const sbuf_t *datagramSniffView(sniffrouter_lstate_t *ls, const sbuf_t *last)
{
    if (bufferqueueGetEntryCount(&ls->datagrams) == 1)
        return last;

    // Only build a separate byte view when classification spans multiple datagrams.
    const size_t total = bufferqueueGetLength(&ls->datagrams);
    if (ls->pending == NULL)
    {
        ls->pending = sbufCreateWithPadding(total, 0);
        sbufConcatNoCheck(ls->pending, bufferqueueFront(&ls->datagrams));
    }
    else
        ls->pending = sbufReserveSpace(ls->pending, total);

    sbufConcatNoCheck(ls->pending, last);
    return ls->pending;
}

static void forwardSelectedPayload(tunnel_t *t, line_t *l, const sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    if (ls->route_kind == kSniffRouteTarget)
        tunnelUpStreamPayload(ls->selected_target, l, buf);
    else
        tunnelNextUpStreamPayload(t, l, buf);
}

static sbuf_t *takeReplayPayload(sniffrouter_lstate_t *ls)
{
    if (ls->datagram_input)
        return bufferqueuePopFront(&ls->datagrams);

    sbuf_t *buf = ls->pending;
    ls->pending = NULL;
    return buf;
}

void sniffrouterCommitRoute(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, tunnel_t *target)
{
    // Keep the accepted stream batch separate from the nested input budget.
    // UDP replays the original datagrams and no longer needs the combined view.
    sbuf_t *first = ls->pending;
    ls->pending   = NULL;
    if (ls->datagram_input && first != NULL)
    {
        sbufDestroy(first);
        first = NULL;
    }
    buffer_pool_t *pool = first == NULL ? NULL : lineGetBufferPool(l);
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
        sbuf_t *out = first != NULL ? first : takeReplayPayload(ls);
        first       = NULL;
        if (out == NULL)
        {
            ls->replaying = false;
            if (ls->route_kind == kSniffRouteDefault)
            {
                sniffrouterLinestateDestroy(l, ls);
                tunnelBypassLine(t, l);
            }
            else if (ls->datagram_input)
                bufferqueueDestroy(&ls->datagrams);
            break;
        }
        forwardSelectedPayload(t, l, ls, out);
    }

    if (first != NULL)
        bufferpoolReuseBuffer(pool, first);
    lineUnref(l);
}

static void classifyInitialPayload(tunnel_t *t, line_t *l, sniffrouter_lstate_t *ls, sbuf_t *buf)
{
    const sbuf_t *view;
    if (ls->datagram_input)
    {
        const sbuf_t *last = queueDatagram(t, l, ls, buf);
        if (last == NULL)
            return;
        view = datagramSniffView(ls, last);
    }
    else
    {
        if (! bufferStream(t, l, ls, buf))
            return;
        view = ls->pending;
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

void sniffrouterTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);
    if (ls->replaying)
    {
        if (ls->datagram_input)
            discard queueDatagram(t, l, ls, buf);
        else
            discard bufferStream(t, l, ls, buf);
        return;
    }
    if (ls->route_kind != kSniffRouteUndecided)
    {
        forwardSelectedPayload(t, l, ls, buf);
        return;
    }
    classifyInitialPayload(t, l, ls, buf);
}
