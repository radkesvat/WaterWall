#include "structure.h"
#include "tunnel_admission.h"

#include "loggers/network_logger.h"

static void releaseProducer(void *userdata)
{
    realityclient_lstate_t *ls = userdata;
    tunnel_t               *t  = ls->owner;
    line_t                 *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    if (! tunnelDispatchCanStartBatch(l))
    {
        discard wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->producer_wake, releaseProducer, ls);
        return;
    }
    if (ls->phase != kRealityClientPhaseRealityActive || bufferqueueGetEntryCount(&ls->pending_up) != 0)
        return;
    ls->plaintext_producer_paused = false;
    if (! ls->next_paused)
        tunnelPrevDownStreamResume(t, l);
}

static bool realityclientSetSourcePaused(tunnel_t *t, line_t *l, bool paused)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
        return false;
    if (paused == ls->plaintext_producer_paused)
        return true;
    if (! paused && (tunnelDispatchHasFeedback(l) || wloopDeferPending(&ls->producer_wake)))
    {
        /* Do not release the startup hold ahead of the last wire Pause. */
        discard wloopDefer(getWorkerLoop(lineGetWID(l)), &ls->producer_wake, releaseProducer, ls);
        return true;
    }
    ls->plaintext_producer_paused = paused;
    if (! ls->next_paused)
    {
        if (paused)
            tunnelPrevDownStreamPause(t, l);
        else
            tunnelPrevDownStreamResume(t, l);
    }
    return true;
}

/* The only drains are a protected upstream writer and handshake completion
 * under a downstream (possibly private TLS) frame. Neither can be interrupted
 * by another writer. */
static bool sendPlaintext(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->phase == kRealityClientPhaseRealityActive);
    assert(ls->tls_version != kRealityV2Tls13 || ls->handoff_confirm_sent);
    buffer_budget_reservation_t active = {0};
    while (buf != NULL || (buf = bufferqueuePopFrontReserved(&ls->pending_up, &active)) != NULL)
    {
        const uint32_t chunk = (uint32_t) min(sbufGetLength(buf), (size_t) kRealityV2MaxPlaintextFragment);
        sbuf_t        *frame = NULL;
        if (chunk != 0)
        {
            frame = realityclientEncryptFrame(t, l, kRealityV2RecordKindApplicationData, sbufGetRawPtr(buf), chunk);
            if (UNLIKELY(frame == NULL))
            {
                lineReuseBuffer(l, buf);
                bufferbudgetReservationRelease(&active);
                LOGW("RealityClient: failed to encrypt application payload");
                realityclientCloseLineBidirectional(t, l);
                return false;
            }
        }
        if (sbufGetLength(buf) == chunk)
        {
            lineReuseBuffer(l, buf);
            buf = NULL;
            bufferbudgetReservationRelease(&active);
        }
        else
        {
            sbufShiftRight(buf, chunk);
            if (active.budget != NULL)
                bufferbudgetReservationSetBytes(&active, sbufGetLength(buf));
        }
        if (frame == NULL)
            continue;
        tunnelNextUpStreamPayload(t, l, frame);
    }
    return realityclientSetSourcePaused(t, l, false);
}

bool realityclientFlushPendingUpstream(tunnel_t *t, line_t *l)
{
    return sendPlaintext(t, l, NULL);
}

void realityclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityclient_lstate_t *ls = lineGetState(l, t);

    if (ls->phase == kRealityClientPhaseTerminal)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    /* A direct write is exempt. The startup and deferred writers share the
     * bounded queue, including empty inputs that occupy storage. */
    if (ls->phase != kRealityClientPhaseRealityActive || tunnelPayloadIsReplay(t, l) ||
        bufferqueueGetEntryCount(&ls->pending_up) != 0)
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
        if (! realityclientSetSourcePaused(t, l, true) || ls->phase != kRealityClientPhaseRealityActive)
            return;
        buf = NULL;
    }
    discard sendPlaintext(t, l, buf);
}
