#include "structure.h"

#include "loggers/network_logger.h"

enum
{
    kRouterPendingBytes   = 2U * 1024U * 1024U,
    kRouterDatagramCharge = 4U * 1024U * 1024U,
    kRouterDatagramCount  = 1024U
};

static void routerBufferPendingPayload(line_t *l, router_lstate_t *ls, sbuf_t *buf)
{
    if (ls->pending == NULL)
    {
        ls->pending = buf;
        return;
    }

    uint32_t need = sbufGetLength(ls->pending) + sbufGetLength(buf);
    ls->pending   = sbufReserveSpace(ls->pending, need);
    sbufConcatNoCheck(ls->pending, buf);
    lineReuseBuffer(l, buf);
}

static void routerForwardPayload(tunnel_t *t, line_t *l, router_lstate_t *ls, sbuf_t *buf)
{
    if (ls->route == kRouterRouteTarget)
    {
        tunnelUpStreamPayload(ls->target, l, buf);
        return;
    }

    tunnelNextUpStreamPayload(t, l, buf);
}

static void routerRejectPendingPayload(tunnel_t *t, line_t *l, router_lstate_t *ls, sbuf_t *buf)
{
    const uint8_t route  = ls->route;
    tunnel_t     *target = ls->target;
    lineRef(l);
    lineReuseBuffer(l, buf);
    routerLinestateDestroy(l, ls);
    if (route == kRouterRouteTarget)
        tunnelUpStreamFin(target, l);
    else if (route == kRouterRouteDefault)
        tunnelNextUpStreamFinish(t, l);
    if (lineIsAlive(l))
        tunnelPrevDownStreamFinish(t, l);
    lineUnref(l);
}

static bool routerQueueDatagram(tunnel_t *t, line_t *l, router_lstate_t *ls, sbuf_t **buf)
{
    // Both initial and reentrant deliveries are charged and replayed as ordinary buffers.
    *buf                = sbufEnsureOrdinary(lineGetBufferPool(l), *buf);
    const size_t bytes  = sbufGetLength(*buf);
    const size_t charge = sbufGetQueueCharge(*buf);
    if (bytes > kRouterPendingBytes || bufferqueueGetLength(&ls->datagrams) > kRouterPendingBytes - bytes ||
        charge > kRouterDatagramCharge || bufferqueueGetCharge(&ls->datagrams) > kRouterDatagramCharge - charge ||
        bufferqueueGetEntryCount(&ls->datagrams) >= kRouterDatagramCount)
    {
        LOGE("Router: closing line: pending datagram admission refused "
             "(queued_bytes=%zu, incoming_bytes=%zu, byte_limit=%u, queued_charge_bytes=%zu, "
             "incoming_charge_bytes=%zu, charge_limit_bytes=%u, queued_datagrams=%zu, datagram_limit=%u)",
             bufferqueueGetLength(&ls->datagrams),
             bytes,
             (unsigned) kRouterPendingBytes,
             bufferqueueGetCharge(&ls->datagrams),
             charge,
             (unsigned) kRouterDatagramCharge,
             bufferqueueGetEntryCount(&ls->datagrams),
             (unsigned) kRouterDatagramCount);
        routerRejectPendingPayload(t, l, ls, *buf);
        return false;
    }
    *buf = bufferqueuePushBack(&ls->datagrams, *buf);
    return true;
}

static void routerAppendDatagramSniffView(router_lstate_t *ls, const sbuf_t *buf)
{
    // The queue owns buf. Copy only the inspection view; replay uses the original entries.
    const uint32_t length     = sbufGetLength(buf);
    const uint32_t old_length = ls->pending != NULL ? sbufGetLength(ls->pending) : 0;
    const uint32_t total      = old_length + length; // bounded by datagram queue admission
    if (ls->pending == NULL)
        ls->pending = sbufCreateWithPadding(total, 0);
    else
        ls->pending = sbufReserveSpace(ls->pending, total);
    sbufConcatNoCheck(ls->pending, buf);
}

void routerCommitRoute(tunnel_t *t, line_t *l, router_lstate_t *ls, router_match_t match, sbuf_t *first)
{
    const uint8_t transport = addresscontextChooseTransport(ls->network_offer & kAddressContextTransportBoth,
                                                            match.eligible_networks & kAddressContextTransportBoth);
    if (transport != 0)
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(l), transport);

    tunnel_t      *target = match.target;
    buffer_pool_t *pool   = first == NULL ? NULL : lineGetBufferPool(l);
    lineRef(l);

    ls->target    = target;
    ls->route     = target != NULL ? kRouterRouteTarget : kRouterRouteDefault;
    ls->replaying = true;
    if (target != NULL)
    {
        tunnelUpStreamInit(target, l);
    }
    else
    {
        tunnelNextUpStreamInit(t, l);
    }

    if (lineIsAlive(l) && ls->pending_pause)
    {
        // Keep startup input queued until this notification returns, including reentry.
        routerTunnelUpStreamPause(t, l);
    }

    // Keep the accepted first delivery ahead of input submitted from Init/Est.
    // Reentry joins the pending FIFO until Init and every startup handoff return.
    while (lineIsAlive(l) && ls->replaying)
    {
        if (first == NULL)
        {
            if (ls->preserve_deliveries)
                first = bufferqueuePopFront(&ls->datagrams);
            else
            {
                first       = ls->pending;
                ls->pending = NULL;
            }
        }
        if (first == NULL)
        {
            ls->replaying = false;
            if (target == NULL || target == t->next)
            {
                routerLinestateDestroy(l, ls);
                tunnelBypassLine(t, l);
            }
            break;
        }

        sbuf_t *out = first;
        first       = NULL;
        routerForwardPayload(t, l, ls, out);
    }

    if (first != NULL)
    {
        bufferpoolReuseBuffer(pool, first);
    }

    lineUnref(l);
}

static void routerBufferReentrantPayload(tunnel_t *t, line_t *l, router_lstate_t *ls, sbuf_t *buf)
{
    if (ls->preserve_deliveries)
    {
        discard routerQueueDatagram(t, l, ls, &buf);
        return;
    }
    const uint32_t limit    = kRouterPendingBytes;
    const uint32_t queued   = ls->pending != NULL ? sbufGetLength(ls->pending) : 0;
    const uint32_t incoming = sbufGetLength(buf);
    if (incoming > limit || queued > limit - incoming)
    {
        LOGE("Router: closing line: initial replay byte limit exceeded "
             "(queued_bytes=%u, incoming_bytes=%u, limit_bytes=%u)",
             queued,
             incoming,
             limit);
        routerRejectPendingPayload(t, l, ls, buf);
        return;
    }

    buf = sbufEnsureOrdinary(lineGetBufferPool(l), buf);
    routerBufferPendingPayload(l, ls, buf);
}

void routerTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    router_tstate_t *ts = tunnelGetState(t);
    router_lstate_t *ls = lineGetState(l, t);

    if (ls->route != kRouterRouteUndecided)
    {
        if (ls->replaying)
        {
            routerBufferReentrantPayload(t, l, ls, buf);
            return;
        }
        routerForwardPayload(t, l, ls, buf);
        return;
    }

    // Sniffing and pending storage use ordinary memory until the route is committed.
    if (ls->preserve_deliveries)
    {
        if (! routerQueueDatagram(t, l, ls, &buf))
            return;
        routerAppendDatagramSniffView(ls, buf);
    }
    else
        routerBufferPendingPayload(l, ls, sbufEnsureOrdinary(lineGetBufferPool(l), buf));

    router_match_ctx_t mctx = {
        .router_state = ts,
        .line         = l,
        .line_state   = ls,
        .payload      = sbufGetRawPtr(ls->pending),
        .payload_len  = sbufGetLength(ls->pending),
    };

    router_match_t match = routerClassify(ts, &mctx);
    if (match.result == kRouterClassifyNeedMore)
    {
        // Keep incomplete protocol metadata for the next delivery.
        return;
    }

    if (match.result == kRouterClassifyError)
    {
        // No route was committed, so the selected/default branch never received Init and only the previous side
        // may be closed. routerLinestateDestroy() recycles the pending payload.
        LOGE("Router: rule evaluation failed at runtime, closing this line");
        routerLinestateDestroy(l, ls);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }

    sbuf_t *first = ls->pending;
    ls->pending   = NULL;
    if (ls->preserve_deliveries)
    {
        // The FIFO owns the datagrams. Only the private inspection copy is discarded.
        sbufDestroy(first);
        first = NULL;
    }

    routerCommitRoute(t, l, ls, match, first);
}
