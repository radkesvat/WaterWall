#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

size_t tlsclientRecordPaddingCallback(SSL *ssl, uint8_t type, size_t plaintext_len, size_t max_padding, void *arg)
{
    tlsclient_lstate_t *ls = arg;
    assert(ssl != NULL && ls != NULL && ls->ssl == ssl);
    if (ls->resources_released || ls->shaping_retired || ! ls->handshake_completed ||
        SSL_version(ssl) != TLS1_3_VERSION)
    {
        return 0;
    }

    assert(ls->tunnel != NULL);
    tlsclient_tstate_t         *ts                = tunnelGetState(ls->tunnel);
    tlsrecordshaping_decision_t decision          = {0};
    uint32_t                    effective_padding = 0;

    if (type == SSL3_RT_APPLICATION_DATA && plaintext_len > 0)
    {
        discard tlsrecordshapingSample(&ts->record_shaping, &ls->shaping_state, &decision);
        effective_padding =
            decision.requested_padding_bytes < max_padding ? decision.requested_padding_bytes : (uint32_t) max_padding;
        tlsrecordshapingRecordEffectivePadding(&ls->shaping_state, &decision, effective_padding);
    }

    if (! tlsrecordshapingOutputQueuePushMetadata(&ls->shaping_output, decision.delay_ms))
    {
        ls->shaping_metadata_error = true;
        return 0;
    }
    return effective_padding;
}

void tlsclientCancelShapedOutputTimer(tlsclient_lstate_t *ls)
{
    tunnelWakeCancel(&ls->shaping_output_timer);
}

static void tlsclientWakeOutput(void *userdata);

static bool tlsclientSetShapingPressure(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool pause, bool independent)
{
    if (pause == ls->shaping_producer_paused || ls->upstream_finished)
        return true;
    ls->shaping_producer_paused = pause;
    if (pause)
        tunnelHoldUpstreamInput(t, l);
    else if (! tunnelRetryPending(t, l, true))
        tunnelReleaseUpstreamInput(t, l);
    return ! independent || (lineCanStartWork(l, t) && ! ls->resources_released);
}

static bool tlsclientTryRetireShaping(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    if (ls->shaping_retired)
    {
        return true;
    }

    tlsclient_tstate_t *ts = tunnelGetState(t);
    if (ls->resources_released || ls->upstream_finished || ! ls->shaping_output.initialized ||
        ! tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state) ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return true;
    }

    if (ls->wbio == NULL || BIO_ctrl_pending(ls->wbio) != 0)
    {
        LOGW("TlsClient: refusing to retire record shaping with pending TLS write BIO bytes");
        return false;
    }

    tlsclientCancelShapedOutputTimer(ls);

    ls->shaping_retired = true;
    tlsrecordshapingOutputQueueDestroy(&ls->shaping_output);

    if (ls->ssl != NULL && ! SSL_set_tls13_record_padding_callback(ls->ssl, NULL, NULL, 0) && ls->verbose)
    {
        LOGW("TlsClient: could not clear the retired TLS 1.3 record padding callback");
    }
    if (ls->verbose)
    {
        LOGD("TlsClient: configured TLS 1.3 record shaping scope drained; output shaper retired");
    }

    return tlsclientSetShapingPressure(t, l, ls, false, independent);
}

static bool tlsclientUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    const tlsclient_tstate_t *ts        = tunnelGetState(t);
    const bool                exhausted = tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state);
    if (exhausted && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        return tlsclientTryRetireShaping(t, l, ls, independent);

    /* After the final shaped record, keep later writes behind its deadline. */
    const bool pause =
        exhausted || tunnelRetryPending(t, l, true) ||
        (tunnelWakePending(&ls->output_wake) && ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output)) ||
        tlsrecordshapingOutputQueueShouldPause(&ls->shaping_output, ls->shaping_producer_paused);
    return tlsclientSetShapingPressure(t, l, ls, pause, independent);
}

bool tlsclientDrainShapedOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool force, bool independent)
{
    if (ls->shaping_retired)
    {
        return true;
    }
    if (ls->resources_released || ! ls->shaping_output.initialized)
    {
        return false;
    }

    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    for (size_t sent = 0; force || (! tunnelWakePending(&ls->output_wake) && ! tunnelRetryPending(t, l, true)); ++sent)
    {
        const uint64_t now_ms = wloopNowMonotonicMS(loop);
        if (! force)
        {
            const sbuf_t *head = tlsrecordshapingOutputQueuePeekReady(&ls->shaping_output, now_ms);
            /* A final handoff can silently close the wire. Settle that
             * handoff before retiring the FIFO and reopening plaintext. */
            if (head == NULL && sent == 0)
                break;
            if (head != NULL && sent == kTlsRecordShapingTurnRecords)
            {
                if (! tunnelDefer(t, l, &ls->output_wake, kTunnelWakeOrdinary, tlsclientWakeOutput, ls))
                    return false;
                break;
            }
            const tunnel_progress_t progress = tunnelWriteUpstream(t, l);
            /* A wire-side Finish can seal this edge after the previous
             * handoff. Its cleanup owns the undeliverable suffix. */
            if (progress == kTunnelFlowStopped)
                return tunnelOutputSealed(t, l, true);
            if (progress == kTunnelFlowWaiting)
            {
                if (! tlsclientSetShapingPressure(t, l, ls, true, independent))
                    return false;
                break;
            }
            if (head == NULL)
                break;
        }
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
            break;
        if (! tlsclientSendWire(t, l, ls, record, independent))
            return false;
        if (ls->shaping_retired)
            return true;
    }
    return tlsclientUpdateShapingBackpressure(t, l, ls, independent);
}

/* The deadline, burst continuation and writer retry all own this slot. */
static void tlsclientWakeOutput(void *userdata)
{
    tlsclient_lstate_t *ls = userdata;
    tunnel_t           *t  = ls->tunnel;
    line_t             *l  = ls->line;
    if ((! tlsclientDrainShapedOutput(t, l, ls, false, false) || ! tlsclientScheduleShapedOutput(t, l, ls, false)) &&
        ! l->aborting)
        tunnelFailLine(t, l);
}

void tlsclientWireReady(tunnel_t *t, line_t *l)
{
    if (tunnelWriteUpstream(t, l) != kTunnelFlowProceed)
        return;
    tlsclient_lstate_t *ls = lineGetState(l, t);
    /* An inbound callback may have started draining a due prefix
     * before its timer fired. Finish that work on the writer wake. */
    if (ls->shaping_producer_paused)
        tlsclientWakeOutput(ls);
    else
        tunnelReleaseUpstreamInput(t, l);
}

bool tlsclientScheduleShapedOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    if (ls->upstream_finished || ls->shaping_retired)
    {
        return true;
    }
    if (ls->resources_released || ! ls->shaping_output.initialized)
    {
        return false;
    }

    tlsclient_tstate_t *ts = tunnelGetState(t);
    if (tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state) &&
        tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return tlsclientTryRetireShaping(t, l, ls, independent);
    }

    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    while (! tunnelWakePending(&ls->shaping_output_timer) && ! ls->shaping_retired &&
           ! tunnelOutputSealed(t, l, true) && ! tunnelRetryPending(t, l, true) &&
           ! tunnelWakePending(&ls->output_wake))
    {
        uint32_t delay_ms;
        if (! tlsrecordshapingOutputQueueNextDelay(&ls->shaping_output, wloopNowMonotonicMS(loop), &delay_ms))
            break;
        if (delay_ms == 0)
        {
            /* The ready prefix can have a delayed suffix. Recheck after the
             * handoff in case it retired the shaper or armed its own timer. */
            if (! tlsclientDrainShapedOutput(t, l, ls, false, independent))
                return false;
            continue;
        }

        if (tunnelTimerArmDeadline(
                t, l, &ls->shaping_output_timer, delay_ms, kTunnelWakeOrdinary, tlsclientWakeOutput, ls))
            break;
        if (! ls->shaping_timer_failure_logged)
        {
            LOGW("TlsClient: record shaping timer admission rejected, draining queued ciphertext immediately");
            ls->shaping_timer_failure_logged = true;
        }
        tlsrecordshapingOutputQueueClearDelays(&ls->shaping_output);
        return tlsclientDrainShapedOutput(t, l, ls, false, independent);
    }
    return true;
}
