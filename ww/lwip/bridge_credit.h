#pragma once

#include "wwapi.h"

#include "lwip/opt.h"
#include "net/tunnel_admission.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "net/tunnel_progress.h"
#include "net/tunnel_stream.h"

/* The task queue, unread suffix and submitted prefix together consume
 * at most one TCP receive window. Only pending has entered the chain. */
typedef struct ww_lwip_bridge_credit_s
{
    sbuf_t  *tail;
    uint32_t pending;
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

/* A posted owner task holds the allocation, but only a protected turn
 * may borrow the attached writer's WW cursor. A FIN already waiting for
 * earlier writes may have sealed the slot to new work. */
static inline void wwLwipBridgeRunWriter(tunnel_t *t, line_t *line, LineTaskFnNoBuf run)
{
    tunnel_drain_t token = {0};
    if (! tunnelRetainDrain(t, line, &token))
        return;
    ww_lwip_bridge_retry_t task = {t, line, run};
    discard                tunnelRunDrain(&token, wwLwipBridgeRunRetry, &task);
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

/* A local EOF seals the read edge. Keep poll and ACK retries for
 * previously admitted writes until the endpoint's Finish runs. */
static inline void wwLwipBridgeClose(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line, bool upstream)
{
    tunnelCancelRetry(t, line, upstream);
    if (tunnelInputHeld(t, line, ! upstream) && ! wwLwipBridgeWakeWriter(credit, t, line))
        return;
    tunnelCloseAfterInput(t, line, ! upstream);
}

/* The FIN task follows all receive tasks. An unread suffix can be a
 * whole window and need more space than WW has left. Use the existing
 * read retry to submit it under the original close deadline. */
static inline void wwLwipBridgePeerFinished(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line, bool upstream,
                                            LineTaskFnNoBuf retry)
{
    if (! tunnelCanSend(t, line, upstream))
        return;
    if (credit->tail && ! tunnelStartCloseDeadline(t, line))
        return;
    assert(! credit->tail || tunnelRetryPending(t, line, upstream));
    credit->retry_write = retry;
    if (! credit->tail)
        wwLwipBridgeClose(credit, t, line, upstream);
}

/* A new task has already read its bytes from TCP. Only the first piece
 * gets an optimistic turn. While a retry owns the cursor, later tasks
 * join its uncredited suffix. A NULL buffer is that retry. */
WW_MUST_USE static inline uint32_t wwLwipBridgeReceive(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line,
                                                       bool upstream, sbuf_t *buf)
{
    if (buf)
    {
        if (credit->tail)
        {
            buffer_pool_t *pool   = lineGetBufferPool(line);
            const uint32_t length = sbufGetLength(credit->tail) + sbufGetLength(buf);
            credit->tail          = wwLwipBridgeReserveReceive(pool, credit->tail, length);
            wwLwipBridgeAppendReceive(credit->tail, buf);
            bufferpoolReuseBuffer(pool, buf);
        }
        else
            credit->tail = buf;
        if (tunnelRetryPending(t, line, upstream))
            return 0;
    }
    else if (tunnelWrite(t, line, upstream) != kTunnelFlowProceed)
        return 0;

    while (credit->tail)
    {
        sbuf_t                       *piece  = tunnelTakeStreamPiece(line, &credit->tail);
        const uint32_t                amount = sbufGetLength(piece);
        const tunnel_payload_result_t result = tunnelSubmitPayload(t, line, upstream, piece, NULL, NULL);
        // The task keeps the allocation. A direct submission can retire its slot.
        if (! lineCanStartWork(line, t) || ! tunnelCanSend(t, line, upstream))
            return 0;
        if (result == kTunnelPayloadRefused)
        {
            tunnelFailLine(t, line);
            return 0;
        }
        credit->pending += amount;
        if (credit->retry_write && ! credit->tail)
        {
            // The closer returns the outstanding credit. EOF does not wait
            // for a pressure release when there are no unread bytes.
            wwLwipBridgeClose(credit, t, line, upstream);
            return 0;
        }
        // Like TcpConnector, allow a decoder to keep reading control data
        // when only the decoded direction farther along is congested.
        if (tunnelConsumerPaused(t, line, upstream) ||
            (tunnelProducerShouldYield(line, upstream) && tunnelNeighborPayloadBlocked(t, line, upstream)))
        {
            const tunnel_progress_t progress = tunnelWrite(t, line, upstream);
            assert(progress != kTunnelFlowProceed);
            discard progress;
            return 0;
        }
    }

    const uint32_t received = credit->pending;
    credit->pending         = 0;
    return received;
}

static inline void wwLwipBridgeCancelCredit(ww_lwip_bridge_credit_t *credit, line_t *line)
{
    if (wloopDeferPending(&credit->retry_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &credit->retry_wake);
    tunnelCancelDrain(&credit->retry);
    if (credit->tail != NULL)
        lineReuseBuffer(line, credit->tail);
    *credit = (ww_lwip_bridge_credit_t) {0};
}
