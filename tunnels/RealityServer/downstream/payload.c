#include "structure.h"

#include "loggers/network_logger.h"

static void realityserverSendPlaintext(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    buffer_pool_t *pool   = lineGetBufferPool(l);
    while (buf != NULL)
    {
        const uint32_t chunk = min(sbufGetLength(buf), (uint32_t) kRealityV2MaxPlaintextFragment);
        sbuf_t *frame = realityserverEncryptFrame(t, l, kRealityV2RecordKindApplicationData, sbufGetRawPtr(buf), chunk);
        if (frame == NULL)
        {
            LOGW("RealityServer: failed to encrypt downstream payload");
            bufferpoolReuseBuffer(pool, buf);
            tunnelFailLine(t, l);
            return;
        }

        const size_t remaining = sbufGetLength(buf) - chunk;
        if (remaining == 0)
        {
            bufferpoolReuseBuffer(pool, buf);
            buf = NULL;
        }
        else
            sbufShiftRight(buf, chunk);
        tunnelPrevDownstreamPayload(t, l, frame);
    }
}

static void realityserverSendCover(tunnel_t *t, line_t *l, sbuf_t *buf)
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
                discard realityserverSendHandoffAckAtBoundary(t, l);
                return;
            }
            if (! realityserverTlsRecordBoundaryTrackerFeed(boundary, sbufGetRawPtr(buf), len, true, &count))
            {
                bufferpoolReuseBuffer(pool, buf);
                realityserverCloseLineBidirectional(t, l);
                return;
            }
            if (count == 0)
            {
                bufferpoolReuseBuffer(pool, buf);
                return;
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
                return;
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

        tunnelPrevDownstreamPayload(t, l, prefix);

        if (ls->mode == kRealityServerModeHandoffAwaitBoundary)
        {
            if (buf != NULL)
            {
                bufferpoolReuseBuffer(pool, buf);
            }
            if (! realityserverTlsRecordBoundaryTrackerIsAtBoundary(boundary))
                return;
            discard realityserverSendHandoffAckAtBoundary(t, l);
            return;
        }
    }
}

input_result_t realityserverTunnelDownstreamPayload(tunnel_t *t, line_t *source, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    line_t *l = realityserverFrontend(t, source);
    if (l == NULL)
    {
        lineReuseBuffer(source, buf);
        return kInputReady;
    }
    if (l == source)
    {
        if (sbufGetLength(buf) == 0)
            lineReuseBuffer(l, buf);
        else
            realityserverSendPlaintext(t, l, buf);
        return kInputReady;
    }
    /* The visitor owns this callback. The frontend is a separate line
     * and cannot execute callbacks until the visitor returns. */
    const realityserver_lstate_t *ls = lineGetState(l, t);
    if (ls->mode == kRealityServerModeVisitor)
        tunnelPrevDownstreamPayload(t, l, buf);
    else
        realityserverSendCover(t, l, buf);
    return kInputReady;
}
