#include "structure.h"

#include "loggers/network_logger.h"

/* A direct synchronous input has no reservation. A queued input stays charged
 * for its allocation until the last byte is consumed or transferred. */
static void realityserverPublishRemainder(realityserver_lstate_t *ls, size_t remaining)
{
    if (ls->backlog == NULL || ls->backlog->active.budget == NULL)
        return;
    if (remaining == 0)
        bufferbudgetReservationRelease(&ls->backlog->active);
    else
        bufferbudgetReservationSetBytes(&ls->backlog->active, remaining);
}

static bool realityserverSendPlaintext(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls   = lineGetState(l, t);
    buffer_pool_t          *pool = lineGetBufferPool(l);
    while (buf != NULL)
    {
        const uint32_t chunk = min(sbufGetLength(buf), (uint32_t) kRealityV2MaxPlaintextFragment);
        sbuf_t *frame = realityserverEncryptFrame(t, l, kRealityV2RecordKindApplicationData, sbufGetRawPtr(buf), chunk);
        if (frame == NULL)
        {
            LOGW("RealityServer: failed to encrypt downstream payload");
            bufferpoolReuseBuffer(pool, buf);
            realityserverCloseLineBidirectional(t, l);
            return false;
        }

        const size_t remaining = sbufGetLength(buf) - chunk;
        if (remaining == 0)
        {
            bufferpoolReuseBuffer(pool, buf);
            buf = NULL;
        }
        else
            sbufShiftRight(buf, chunk);
        realityserverPublishRemainder(ls, remaining);
        tunnelPrevDownStreamPayload(t, l, frame);
        if (! lineIsAlive(l) || ! ls->sending_downstream)
        {
            if (buf != NULL)
                bufferpoolReuseBuffer(pool, buf);
            return false;
        }
    }
    return true;
}

static bool realityserverForwardCover(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    assert(! ls->destination_downstream_cutoff && ! ls->forwarding_cover);
    ls->forwarding_cover = true;
    tunnelPrevDownStreamPayload(t, l, buf);
    if (! lineIsAlive(l) || ! ls->forwarding_cover)
        return false;
    ls->forwarding_cover = false;
    return true;
}

static bool realityserverSendCover(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t                      *ls       = lineGetState(l, t);
    buffer_pool_t                               *pool     = lineGetBufferPool(l);
    realityserver_tls_record_boundary_tracker_t *boundary = &ls->destination_record_boundary;

    /* Only the current record can cross a TLS 1.3 handoff. Recheck the
     * selected branch after each prefix, including for coalesced input. */
    while (buf != NULL)
    {
        const size_t len   = sbufGetLength(buf);
        size_t       count = len;
        if (ls->mode == kRealityServerModeHandoffAwaitBoundary)
        {
            if (realityserverTlsRecordBoundaryTrackerIsAtBoundary(boundary))
            {
                bufferpoolReuseBuffer(pool, buf);
                realityserverPublishRemainder(ls, 0);
                return realityserverSendHandoffAckAtBoundary(t, l);
            }
            if (! realityserverTlsRecordBoundaryTrackerFeed(boundary, sbufGetRawPtr(buf), len, true, &count))
            {
                bufferpoolReuseBuffer(pool, buf);
                realityserverCloseLineBidirectional(t, l);
                return false;
            }
            if (count == 0)
            {
                bufferpoolReuseBuffer(pool, buf);
                realityserverPublishRemainder(ls, 0);
                return true;
            }
            sbufSetLength(buf, count);
        }
        else if (ls->mode == kRealityServerModePending && len != 0)
        {
            if (! realityserverTlsRecordBoundaryTrackerFeed(boundary, sbufGetRawPtr(buf), len, true, &count))
                count = len;
            if (! realityserverObserveDownstreamHandshake(t, l, sbufGetRawPtr(buf), count))
            {
                bufferpoolReuseBuffer(pool, buf);
                return false;
            }
            if (ls->mode == kRealityServerModeVisitor)
                count = len;
        }

        sbuf_t *prefix = buf;
        if (count < sbufGetLength(buf))
        {
            prefix = bufferpoolGetBestFit(pool, count, bufferpoolGetLargeBufferPadding(pool));
            sbufWriteBuf(prefix, buf, count);
            sbufSetLength(prefix, count);
            sbufShiftRight(buf, count);
        }
        else
            buf = NULL;

        realityserverPublishRemainder(ls, buf != NULL ? sbufGetLength(buf) : 0);
        if (! realityserverForwardCover(t, l, prefix))
        {
            if (buf != NULL)
                bufferpoolReuseBuffer(pool, buf);
            return false;
        }

        if (ls->mode == kRealityServerModeHandoffAwaitBoundary)
        {
            if (buf != NULL)
            {
                bufferpoolReuseBuffer(pool, buf);
                realityserverPublishRemainder(ls, 0);
            }
            if (! realityserverTlsRecordBoundaryTrackerIsAtBoundary(boundary))
                return true;
            return realityserverSendHandoffAckAtBoundary(t, l);
        }
    }
    return true;
}

void realityserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls = lineGetState(l, t);
    if (! realityserverDownstreamIsOpen(ls) || (ls->mode == kRealityServerModeAuthorized && sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->sending_downstream)
    {
        if (ls->backlog == NULL)
        {
            ls->backlog = memoryAllocateZero(sizeof(*ls->backlog));
            bufferqueueInitEmpty(&ls->backlog->queue);
            bufferbudgetInit(&ls->backlog->budget,
                             (buffer_budget_cost_t) {kRealityServerPendingBytes, kRealityServerPendingCharge});
            bufferqueueAttachBudget(&ls->backlog->queue, &ls->backlog->budget);
        }
        if (! bufferqueueTryPushBack(&ls->backlog->queue, &buf))
        {
            lineReuseBuffer(l, buf);
            realityserverCloseLineBidirectional(t, l);
        }
        return;
    }
    if (ls->mode == kRealityServerModeVisitor)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }

    /* One reference covers the direct send and any nested FIFO drain.
     * Each callout checks both line life and the active branch. */
    lineRef(l);
    ls->sending_downstream = true;
    do
    {
        const bool sent = ls->mode == kRealityServerModeAuthorized ? realityserverSendPlaintext(t, l, buf)
                                                                   : realityserverSendCover(t, l, buf);
        if (! sent || ! ls->sending_downstream)
        {
            lineUnref(l);
            return;
        }
        if (ls->backlog == NULL)
            break;
        buf = bufferqueuePopFrontReserved(&ls->backlog->queue, &ls->backlog->active);
    } while (buf != NULL);
    ls->sending_downstream = false;
    lineUnref(l);
}
