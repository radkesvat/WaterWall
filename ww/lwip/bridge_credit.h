#pragma once

#include "wwapi.h"

#include "lwip/opt.h"
#include "net/tunnel_admission.h"
#include "net/tunnel_dispatch.h"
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
    // FIN can seal this endpoint while a previous short write still owns
    // the gate. Its poll or ACK must leave lwIP before replay can continue.
    tunnel_drain_t   retry;
    wloop_deferred_t retry_wake;
    LineTaskFnNoBuf  retry_write;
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

/* Receives already in flight can total TCP_WND. Keep one coalesced
 * suffix within that same uncredited window. The first accepted task can cross Pause, later pieces wait. */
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
    if (paused || tunnelFeedbackPending(&credit->delivery) || tunnelDeliveryPending(line, upstream))
        return NULL;

    sbuf_t *piece = tunnelTakeStreamPiece(line, &credit->tail);
    credit->pending += sbufGetLength(piece);
    return piece;
}

/* Re-enter the owner task to revalidate its callback gate and routing.
 * Return one aggregate receive-window update only after the final piece. */
static inline bool wwLwipBridgeContinueReceive(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line, bool paused,
                                               LineTaskFnWithBuf deliver)
{
    if (paused || credit->tail == NULL)
        return false;
    sbuf_t *buf  = credit->tail;
    credit->tail = NULL;
    deliver(t, line, buf);
    return true;
}

/* This direction may still be parked beyond the immediate receiver. An
 * independent writer decision can unblock it without waiting for credit. */
static inline void wwLwipBridgeAwaitFeedback(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line, bool upstream,
                                             uint32_t paused, void (*settle)(void *), void *owner)
{
    if (credit->pending != 0 || paused != 0 || credit->tail != NULL)
    {
        const bool admitted =
            tunnelDecide(t, line, upstream, kTunnelDecisionDelivery, false, &credit->delivery, settle, owner);
        discard admitted; // Quiescence leaves credit with the PCB through owner drain.
    }
}

typedef struct ww_lwip_bridge_retry_s
{
    tunnel_t       *tunnel;
    line_t         *line;
    LineTaskFnNoBuf run;
} ww_lwip_bridge_retry_t;

static inline void wwLwipBridgeRunRetry(void *userdata)
{
    const ww_lwip_bridge_retry_t *task = userdata;
    task->run(task->tunnel, task->line);
}

static inline void wwLwipBridgeLeaveStack(void *userdata)
{
    ww_lwip_bridge_credit_t *credit = userdata;
    ww_lwip_bridge_retry_t   task   = {credit->retry.owner, credit->retry.line, credit->retry_write};
    discard                  tunnelRunDrain(&credit->retry, wwLwipBridgeRunRetry, &task);
}

/* Retain only the write retry for the current peer FIN. Cleanup cancels
 * both the loop wake and its permission before releasing the slot. */
static inline bool wwLwipBridgeWakeWriter(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line)
{
    if (wloopDeferPending(&credit->retry_wake))
        return true;
    if (tunnelRetainDrain(t, line, &credit->retry) &&
        wloopDefer(getCurrentWorkerLoop(), &credit->retry_wake, wwLwipBridgeLeaveStack, credit))
        return true;
    tunnelFailLine(t, line);
    return false;
}

/* Run from the ordered FIN task after prior accepted receive tasks. The
 * peer has stopped sending. Place the bounded uncredited suffix behind
 * its earlier pieces before sealing this side, even under pressure.
 * A closed return edge no longer accepts new receives. */
static inline void wwLwipBridgePeerFinished(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line,
                                            bool write_upstream, LineTaskFnNoBuf retry)
{
    tunnelCancelFeedback(&credit->delivery);
    while (credit->tail != NULL && tunnelCanSend(t, line, ! write_upstream))
    {
        sbuf_t *piece = tunnelTakeStreamPiece(line, &credit->tail);
        if (tunnelSubmitPayload(t, line, ! write_upstream, piece, NULL, NULL) == kTunnelPayloadRefused)
        {
            if (lineCanStartWork(line, t) && tunnelCanSend(t, line, ! write_upstream))
                tunnelFailLine(t, line);
            return;
        }
        // The task keeps the allocation. Direct delivery can retire its slot.
        if (! lineCanStartWork(line, t))
            return;
    }
    if (! tunnelCanSend(t, line, ! write_upstream))
        return;
    credit->retry_write = retry;
    // A queued ordinary retry may be revoked when this endpoint seals.
    if (tunnelInputBlocked(t, line, write_upstream) && ! wwLwipBridgeWakeWriter(credit, t, line))
        return;
    tunnelCloseAfterInput(t, line, write_upstream);
}

static inline void wwLwipBridgeCancelCredit(ww_lwip_bridge_credit_t *credit, line_t *line)
{
    tunnelCancelFeedback(&credit->delivery);
    tunnelCancelFeedback(&credit->writer);
    if (wloopDeferPending(&credit->retry_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &credit->retry_wake);
    tunnelCancelDrain(&credit->retry);
    if (credit->tail != NULL)
        lineReuseBuffer(line, credit->tail);
    *credit = (ww_lwip_bridge_credit_t) {0};
}
