#include "structure.h"
#include "tunnel_admission.h"

#include "loggers/network_logger.h"

static bool tlsclientQueuePlaintext(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsclient_lstate_t *ls    = lineGetState(l, t);
    if (UNLIKELY(! bufferqueueTryPushBack(&ls->pending_plaintext_queue, &buf)))
    {
        const buffer_budget_cost_t used            = bufferbudgetGetUsage(&ls->pending_budget);
        const buffer_budget_cost_t limits          = bufferbudgetGetLimits(&ls->pending_budget);
        const size_t               incoming_bytes  = sbufGetLength(buf);
        const size_t               incoming_charge = sbufGetQueueCharge(buf);
        LOGW("TlsClient: closing connection: pending plaintext %s "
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
        tlsclientCloseLineBidirectional(t, l);
        return false;
    }
    ls->plaintext_producer_paused = true;
    return tlsclientUpdateSourcePressure(t, l, false);
}

/* Publish consumption before TLS output can call either neighbour. */
static bool tlsclientWritePlaintextChunk(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    sbuf_t *buf    = ls->pending_plaintext;
    int     length = (int) min(sbufGetLength(buf), (uint32_t) SSL3_RT_MAX_PLAIN_LENGTH);
    int     n      = SSL_write(ls->ssl, sbufGetRawPtr(buf), length);
    if (UNLIKELY(n <= 0))
    {
        LOGW("TlsClient: failed to encrypt application payload");
        return false;
    }
    sbufShiftRight(buf, n);
    bufferbudgetReservationSetBytes(&ls->pending_reservation, sbufGetLength(buf));
    return tlsclientFlushSslOutput(t, l, ls, independent);
}

/* Finish can take over a suspended wake or an independent ciphertext handoff. */
static bool tlsclientPumpPlaintext(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool final, bool independent)
{
    while (final || ! ls->shaping_producer_paused || ls->pending_reservation.budget == &ls->direct_budget)
    {
        if (ls->pending_plaintext == NULL)
        {
            ls->pending_plaintext = bufferqueuePopFrontReserved(&ls->pending_plaintext_queue, &ls->pending_reservation);
            if (ls->pending_plaintext == NULL)
            {
                break;
            }
        }
        if (sbufGetLength(ls->pending_plaintext) == 0)
        {
            lineReuseBuffer(l, ls->pending_plaintext);
            ls->pending_plaintext = NULL;
            bufferbudgetReservationRelease(&ls->pending_reservation);
            continue;
        }
        if (! tlsclientWritePlaintextChunk(t, l, ls, independent))
            return false;
        /* Pending records can reverse direction at handshake completion.
         * Do not turn a bounded early FIFO into an unbounded dispatch burst. */
        if (! final && ls->pending_reservation.budget == &ls->pending_budget && tunnelDispatchHasFeedback(l) &&
            (sbufGetLength(ls->pending_plaintext) != 0 || bufferqueueGetEntryCount(&ls->pending_plaintext_queue) != 0))
        {
            tlsclientYieldOutput(ls);
            break;
        }
    }
    return true;
}

bool tlsclientDrainFinalPlaintext(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->upstream_finished && ls->ssl != NULL);
    if (! ls->handshake_completed)
    {
        const tlsclient_tstate_t *ts = tunnelGetState(t);
        if (ts->handshake_takeover_enabled || ! SSL_is_init_finished(ls->ssl))
            return true;
    }

    /* Submit remaining flight bytes before enabling application record shaping. */
    if (! tlsclientFlushSslOutput(t, l, ls, false))
        return false;
    ls->handshake_completed = true;
    return tlsclientPumpPlaintext(t, l, ls, true, false);
}

bool tlsclientDrainPendingPlaintext(tunnel_t *t, line_t *l, bool independent)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->plaintext_write_in_progress || ! ls->handshake_completed || wloopDeferPending(&ls->output_wake))
        return true;
    ls->plaintext_write_in_progress = true;
    if (! tlsclientPumpPlaintext(t, l, ls, false, independent))
        return false;
    ls->plaintext_write_in_progress = false;
    if (ls->pending_plaintext == NULL && bufferqueueGetEntryCount(&ls->pending_plaintext_queue) == 0)
        ls->plaintext_producer_paused = false;
    return tlsclientUpdateSourcePressure(t, l, independent);
}

void tlsclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->takeover_phase == kTlsClientTakeoverDrain || ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        tunnelNextUpStreamPayload(t, l, buf);
        return;
    }

    if (! ls->handshake_completed || ls->plaintext_write_in_progress || ls->pending_plaintext != NULL ||
        tunnelPayloadIsReplay(t, l) || wloopDeferPending(&ls->output_wake) ||
        bufferqueueGetEntryCount(&ls->pending_plaintext_queue) != 0)
    {
        if (tlsclientQueuePlaintext(t, l, buf) && ! tlsclientDrainPendingPlaintext(t, l, false))
            tlsclientCloseLineBidirectional(t, l);
        return;
    }

    /* This direct input is exempt from the pending plaintext limits. */
    if (UNLIKELY(! bufferbudgetTryReserve(&ls->direct_budget, buf, &ls->pending_reservation)))
    {
        lineReuseBuffer(l, buf);
        tlsclientCloseLineBidirectional(t, l);
        return;
    }
    ls->pending_plaintext = buf;
    if (! tlsclientDrainPendingPlaintext(t, l, false))
        tlsclientCloseLineBidirectional(t, l);
}
