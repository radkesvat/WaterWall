#pragma once

#include "wwapi.h"

#include "lwip/opt.h"
#include "net/tunnel_stream.h"

/* A subset of the PCB's already checked rx_uncredited. The bridge slot
 * owns the decisions. A detached TCP drain accounts for the complete
 * outstanding amount even if Finish wins before reverse feedback settles. */
typedef struct ww_lwip_bridge_credit_s
{
    tunnel_feedback_wait_t delivery;
    tunnel_feedback_wait_t writer;
    sbuf_t                *tail;
    uint32_t               pending;
    bool                   finishing;
} ww_lwip_bridge_credit_t;

static inline void wwLwipBridgeAppendReceive(sbuf_t *dest, const sbuf_t *buf)
{
    const uint32_t length = sbufGetLength(buf);
    uint8_t       *tail   = sbufAppendSpaceInPlace(dest, length);
    if (length < 64)
        memoryCopy(tail, sbufGetRawPtr(buf), length);
    else
        memoryCopyLarge(tail, sbufGetRawPtr(buf), length);
}

/* A custom oversized worker tier must not enlarge the receive window's
 * staging buffer. Dedicated storage keeps the onward chain's padding. */
WW_MUST_USE static inline sbuf_t *wwLwipBridgeReserveReceive(buffer_pool_t *pool, sbuf_t *buf, uint32_t length)
{
    assert(length <= TCP_WND);
    if (buf != NULL)
    {
        const uint32_t capacity = sbufGetWritableCapacity(buf);
        if (capacity >= length)
            return buf;
        length = max(length, min((uint32_t) TCP_WND, capacity * 2U));
    }
    const uint16_t    padding = bufferpoolGetLargeBufferPadding(pool);
    buffer_pool_fit_t fit;
    const bool        fits = bufferpoolQueryBestFit(pool, length, padding, &fit);
    assert(fits);
    discard fits;
    sbuf_t *grown = fit.payload_capacity <= TCP_WND ? bufferpoolGetBestFit(pool, length, padding)
                                                    : sbufCreateWithPadding(length, padding);
    if (buf != NULL)
    {
        wwLwipBridgeAppendReceive(grown, buf);
        bufferpoolReuseBuffer(pool, buf);
    }
    return grown;
}

/* Receives already in flight can total TCP_WND, larger than the normal
 * line's queue. Keep one coalesced suffix within that same uncredited
 * window. The first accepted task can cross Pause, later pieces wait. */
WW_MUST_USE static inline sbuf_t *wwLwipBridgeReceive(ww_lwip_bridge_credit_t *credit, line_t *line, bool upstream,
                                                      sbuf_t *buf, bool paused)
{
    if (credit->tail != NULL)
    {
        buffer_pool_t *pool   = lineGetBufferPool(line);
        const uint32_t length = sbufGetLength(credit->tail) + sbufGetLength(buf);
        credit->tail          = wwLwipBridgeReserveReceive(pool, credit->tail, length);
        wwLwipBridgeAppendReceive(credit->tail, buf);
        bufferpoolReuseBuffer(pool, buf);
        return NULL;
    }
    credit->tail = buf;
    if ((paused && ! credit->finishing) || tunnelFeedbackPending(&credit->delivery) ||
        tunnelDeliveryPending(line, upstream))
        return NULL;

    sbuf_t *piece = tunnelTakeStreamPiece(line, upstream, &credit->tail);
    credit->pending += sbufGetLength(piece);
    return piece;
}

/* If FIN follows an accepted receive in the same worker wake, settle
 * runnable feedback and submit ready data before closing. Never wait for
 * another unblock or Resume from the closing line. Pause only slows a
 * producer. These bytes are already acknowledged, so submit them through it. */
static inline bool wwLwipBridgeBeginFinish(ww_lwip_bridge_credit_t *credit)
{
    if (credit->tail == NULL || credit->finishing)
        return false;
    tunnelCancelFeedback(&credit->delivery);
    credit->finishing = true;
    return true;
}

/* Re-enter the owner task to revalidate its callback gate and routing.
 * Return one aggregate receive-window update only after the final piece. */
static inline bool wwLwipBridgeContinueReceive(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line,
                                               bool upstream, bool paused, LineTaskFnWithBuf deliver,
                                               LineTaskFnNoBuf finish)
{
    /* A receiver that paces itself takes the rest in its next turns. */
    const bool refused = credit->finishing && credit->tail != NULL && tunnelNeighborPayloadRefused(t, line, upstream);
    assert(! credit->finishing || credit->tail == NULL || refused || ! tunnelPayloadPending(line, upstream));
    if (credit->tail != NULL && (credit->finishing ? ! refused : ! paused))
    {
        sbuf_t *buf  = credit->tail;
        credit->tail = NULL;
        deliver(t, line, buf);
        return true;
    }
    if (credit->finishing)
    {
        finish(t, line);
        return true;
    }
    return false;
}

/* Withhold TCP receive credit through parked delivery. A blocked writer
 * uses an independent feedback decision so its Resume can clear that wait. */
static inline void wwLwipBridgeAwaitFeedback(ww_lwip_bridge_credit_t *credit, line_t *line, bool upstream,
                                             uint32_t paused, void (*settle)(void *), void *owner)
{
    if (credit->finishing)
    {
        const bool admitted = tunnelAfterPayloadOrRefusal(line, upstream, &credit->delivery, settle, owner);
        discard    admitted;
    }
    else if (credit->pending != 0 || paused != 0 || credit->tail != NULL)
    {
        const bool admitted = tunnelAfterPayload(line, upstream, &credit->delivery, settle, owner);
        discard    admitted; // Quiescence leaves credit with the PCB through owner drain.
    }
}

static inline void wwLwipBridgeCancelCredit(ww_lwip_bridge_credit_t *credit, line_t *line)
{
    tunnelCancelFeedback(&credit->delivery);
    tunnelCancelFeedback(&credit->writer);
    if (credit->tail != NULL)
        lineReuseBuffer(line, credit->tail);
    credit->tail      = NULL;
    credit->pending   = 0;
    credit->finishing = false;
}
