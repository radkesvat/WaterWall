#include "structure.h"

#include "loggers/network_logger.h"

static bool realityclientSetSourcePaused(tunnel_t *t, line_t *l, bool paused)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
    {
        return false;
    }
    if (paused == ls->plaintext_producer_paused)
    {
        return true;
    }
    ls->plaintext_producer_paused = paused;
    if (ls->next_paused)
    {
        return true;
    }
    if (UNLIKELY(paused ? ! lineCallWithRef(l, tunnelPrevDownStreamPause, t)
                        : ! lineCallWithRef(l, tunnelPrevDownStreamResume, t)))
    {
        return false;
    }
    ls = lineGetState(l, t);
    return ls->phase != kRealityClientPhaseTerminal && ls->read_stream.pool != NULL;
}

/* The outer writer holds the reference. Before each callout, publish
 * consumption and release a finished buffer so nested input sees the true
 * queue allowance. Finish owns the remaining head and queue. */
static bool realityclientWritePlaintext(tunnel_t *t, line_t *l, realityclient_lstate_t *ls)
{
    while (true)
    {
        if (ls->pending_active == NULL)
        {
            if (bufferqueueGetEntryCount(&ls->pending_up) == 0)
            {
                return true;
            }
            ls->pending_active = bufferqueuePopFrontReserved(&ls->pending_up, &ls->pending_reservation);
        }

        sbuf_t        *buf   = ls->pending_active;
        const uint32_t chunk = (uint32_t) min(sbufGetLength(buf), (size_t) kRealityV2MaxPlaintextFragment);
        sbuf_t        *frame = NULL;
        if (chunk != 0)
        {
            frame = realityclientEncryptFrame(t, l, kRealityV2RecordKindApplicationData, sbufGetRawPtr(buf), chunk);
            if (UNLIKELY(frame == NULL))
            {
                LOGW("RealityClient: failed to encrypt application payload");
                realityclientCloseLineBidirectional(t, l);
                return false;
            }
        }

        if (sbufGetLength(buf) == chunk)
        {
            lineReuseBuffer(l, buf);
            ls->pending_active = NULL;
            if (ls->pending_reservation.budget != NULL)
            {
                bufferbudgetReservationRelease(&ls->pending_reservation);
            }
        }
        else
        {
            sbufShiftRight(buf, chunk);
            if (ls->pending_reservation.budget != NULL)
            {
                bufferbudgetReservationSetBytes(&ls->pending_reservation, sbufGetLength(buf));
            }
        }

        if (frame != NULL)
        {
            tunnelNextUpStreamPayload(t, l, frame);
            if (UNLIKELY(! lineIsAlive(l) || ls->phase != kRealityClientPhaseRealityActive))
            {
                return false;
            }
        }
    }
}

bool realityclientFlushPendingUpstream(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_send_in_progress || ls->handoff_completion_in_progress ||
        ls->phase != kRealityClientPhaseRealityActive)
    {
        return ls->phase != kRealityClientPhaseTerminal;
    }
    if (ls->pending_active == NULL && bufferqueueGetEntryCount(&ls->pending_up) == 0)
    {
        return realityclientSetSourcePaused(t, l, false);
    }
    if (UNLIKELY(ls->tls_version == kRealityV2Tls13 && ! ls->handoff_confirm_sent))
    {
        realityclientCloseLineBidirectional(t, l);
        return false;
    }

    lineRef(l);
    ls->upstream_send_in_progress = true;
    if (! realityclientWritePlaintext(t, l, ls))
    {
        lineUnref(l);
        return false;
    }
    ls->upstream_send_in_progress = false;
    lineUnref(l);
    return realityclientSetSourcePaused(t, l, false);
}

void realityclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityclient_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kRealityClientPhaseTerminal)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->phase != kRealityClientPhaseRealityActive || ls->handoff_completion_in_progress ||
        ls->upstream_send_in_progress || ls->pending_active != NULL || bufferqueueGetEntryCount(&ls->pending_up) != 0)
    {
        if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_up, &buf)))
        {
            const buffer_budget_cost_t used            = bufferbudgetGetUsage(&ls->pending_budget);
            const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_budget);
            const size_t               incoming_bytes  = sbufGetLength(buf);
            const size_t               incoming_charge = sbufGetQueueCharge(buf);
            LOGW("RealityClient: closing connection: pending plaintext %s "
                 "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%zu, retained_charge_bytes=%zu, "
                 "incoming_charge_bytes=%zu, limit_charge_bytes=%zu)",
                 incoming_bytes > limits.bytes - used.bytes      ? "byte budget exceeded"
                 : incoming_charge > limits.charge - used.charge ? "storage charge budget exceeded"
                                                                 : "queue admission failed",
                 used.bytes,
                 incoming_bytes,
                 limits.bytes,
                 used.charge,
                 incoming_charge,
                 limits.charge);
            lineReuseBuffer(l, buf);
            realityclientCloseLineBidirectional(t, l);
            return;
        }
        if (LIKELY(realityclientSetSourcePaused(t, l, true)))
        {
            discard realityclientFlushPendingUpstream(t, l);
        }
        return;
    }

    /* Direct input is outside the backlog budget. A reentrant Payload queues
     * behind this head, and the same writer drains it before returning. */
    ls->pending_active = buf;
    discard realityclientFlushPendingUpstream(t, l);
}
