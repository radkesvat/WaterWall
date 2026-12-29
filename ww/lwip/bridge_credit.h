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
    tunnel_wake_t    retry_wake;
    TunnelCallbackFn retry_write;
    void            *writer;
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

/* A worker task already runs in the writer's slot. Only a retry from
 * inside lwIP needs a separate turn that can survive the peer's FIN. */
static inline bool wwLwipBridgeWakeWriter(ww_lwip_bridge_credit_t *credit, tunnel_t *t, line_t *line)
{
    if (tunnelWakePending(&credit->retry_wake) ||
        tunnelDefer(t, line, &credit->retry_wake, kTunnelWakeDrain, credit->retry_write, credit->writer))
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
                                            TunnelCallbackFn retry, void *writer)
{
    if (! tunnelCanSend(t, line, upstream))
        return;
    if (credit->tail && ! tunnelStartCloseDeadline(t, line))
        return;
    assert(! credit->tail || tunnelRetryPending(t, line, upstream));
    credit->retry_write = retry;
    credit->writer      = writer;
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
        // A terminal handoff can still seal the output or abort this line.
        if (! tunnelCanSend(t, line, upstream))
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
    tunnelWakeCancel(&credit->retry_wake);
    if (credit->tail != NULL)
        lineReuseBuffer(line, credit->tail);
    *credit = (ww_lwip_bridge_credit_t) {0};
}
