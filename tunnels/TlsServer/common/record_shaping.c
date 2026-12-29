#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

size_t tlsserverRecordPaddingCallback(SSL *ssl, int type, size_t len, void *arg)
{
    discard arg;

    tlsserver_lstate_t *ls = SSL_get_app_data(ssl);
    if (ls == NULL || ls->ssl != ssl || ls->resources_released || ls->shaping_retired || ! ls->handshake_completed ||
        ls->tunnel == NULL || SSL_version(ssl) != TLS1_3_VERSION)
    {
        return 0;
    }

    tlsserver_tstate_t         *ts                = tunnelGetState(ls->tunnel);
    tlsrecordshaping_decision_t decision          = {0};
    uint32_t                    effective_padding = 0;

    if (type == SSL3_RT_APPLICATION_DATA && len > 0)
    {
        discard tlsrecordshapingSample(&ts->record_shaping, &ls->shaping_state, &decision);

        size_t legal_padding = len < SSL3_RT_MAX_PLAIN_LENGTH ? SSL3_RT_MAX_PLAIN_LENGTH - len : 0;
        effective_padding    = decision.requested_padding_bytes < legal_padding ? decision.requested_padding_bytes
                                                                                : (uint32_t) legal_padding;
        tlsrecordshapingRecordEffectivePadding(&ls->shaping_state, &decision, effective_padding);
    }

    if (! tlsrecordshapingOutputQueuePushPendingMetadata(&ls->shaping_output, decision.delay_ms))
    {
        ls->shaping_metadata_error = true;
        return 0;
    }
    return effective_padding;
}

void tlsserverRecordMessageCallback(int write_p, int version, int content_type, const void *buf, size_t len, SSL *ssl,
                                    void *arg)
{
    discard version;
    discard arg;

    tlsserver_lstate_t *ls = SSL_get_app_data(ssl);
    if (write_p != 1 || content_type != SSL3_RT_HEADER || buf == NULL || len != SSL3_RT_HEADER_LENGTH || ls == NULL ||
        ls->ssl != ssl || ls->resources_released || ls->shaping_retired || ! ls->handshake_completed ||
        ls->tunnel == NULL || SSL_version(ssl) != TLS1_3_VERSION)
    {
        return;
    }

    const uint8_t *header = buf;
    if (header[0] != SSL3_RT_APPLICATION_DATA || header[1] != SSL3_VERSION_MAJOR ||
        header[2] != (TLS1_2_VERSION & 0xff))
    {
        return;
    }

    uint32_t fallback_delay_ms = 0;
    if (! tlsrecordshapingOutputQueueHasPendingMetadata(&ls->shaping_output))
    {
        if (ls->shaping_metadata_error)
        {
            return;
        }

        if (ls->shaping_writing_application)
        {
            /*
             * OpenSSL skips its padding callback when TLSInnerPlaintext has no
             * remaining padding capacity. The record-header callback is still
             * delivered, so a full application record samples its delay here,
             * consumes scope, and records zero effective padding.
             */
            tlsserver_tstate_t         *ts       = tunnelGetState(ls->tunnel);
            tlsrecordshaping_decision_t decision = {0};
            discard                     tlsrecordshapingSample(&ts->record_shaping, &ls->shaping_state, &decision);
            tlsrecordshapingRecordEffectivePadding(&ls->shaping_state, &decision, 0);
            fallback_delay_ms = decision.delay_ms;
        }
    }

    if (! tlsrecordshapingOutputQueueCommitMetadata(&ls->shaping_output, fallback_delay_ms))
    {
        ls->shaping_metadata_error = true;
    }
}

void tlsserverCancelShapedOutputTimer(tlsserver_lstate_t *ls)
{
    tunnelWakeCancel(&ls->shaping_output_timer);
}

static void tlsserverWakeOutput(void *userdata);

static void tlsserverSetShapingPressure(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool pause)
{
    if (pause == ls->shaping_producer_paused || ls->upstream_finished)
        return;
    ls->shaping_producer_paused = pause;
    if (pause)
        tunnelHoldDownstreamInput(t, l);
    else if (! tunnelRetryPending(t, l, false))
        tunnelReleaseDownstreamInput(t, l);
}

static bool tlsserverTryRetireShaping(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->shaping_retired)
    {
        return true;
    }

    tlsserver_tstate_t *ts = tunnelGetState(t);
    if (ls->resources_released || ls->upstream_finished || ! ls->shaping_output.initialized ||
        ! tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state) ||
        ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return true;
    }

    assert(ls->ssl != NULL);
    BIO *wbio = SSL_get_wbio(ls->ssl);
    assert(wbio != NULL);
    if (BIO_ctrl_pending(wbio) != 0)
    {
        LOGW("TlsServer: refusing to retire record shaping with pending TLS write BIO bytes");
        return false;
    }

    tlsserverCancelShapedOutputTimer(ls);

    ls->shaping_retired         = true;
    tlsrecordshapingOutputQueueDestroy(&ls->shaping_output);

    if (ls->verbose)
    {
        LOGD("TlsServer: configured TLS 1.3 record shaping scope drained; output shaper retired");
    }

    tlsserverSetShapingPressure(t, l, ls, false);
    return true;
}

static bool tlsserverUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    const tlsserver_tstate_t *ts        = tunnelGetState(t);
    const bool                exhausted = tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state);
    if (exhausted && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        return tlsserverTryRetireShaping(t, l, ls);

    /* After the final shaped record, keep later writes behind its deadline. */
    const bool pause =
        exhausted || tunnelRetryPending(t, l, false) ||
        (tunnelWakePending(&ls->output_wake) && ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output)) ||
        tlsrecordshapingOutputQueueShouldPause(&ls->shaping_output, ls->shaping_producer_paused);
    tlsserverSetShapingPressure(t, l, ls, pause);
    return true;
}

bool tlsserverDrainShapedOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool force)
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
    for (size_t sent = 0; force || (! tunnelWakePending(&ls->output_wake) && ! tunnelRetryPending(t, l, false)); ++sent)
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
                if (! tunnelDefer(t, l, &ls->output_wake, kTunnelWakeOrdinary, tlsserverWakeOutput, ls))
                    return false;
                break;
            }
            const tunnel_progress_t progress = tunnelWriteDownstream(t, l);
            /* A wire-side Finish can seal this edge after the previous
             * handoff. Its cleanup owns the undeliverable suffix. */
            if (progress == kTunnelFlowStopped)
                return tunnelOutputSealed(t, l, false);
            if (progress == kTunnelFlowWaiting)
            {
                tlsserverSetShapingPressure(t, l, ls, true);
                break;
            }
            if (head == NULL)
                break;
        }
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
            break;
        tunnelPrevDownstreamPayload(t, l, record);
    }
    return tlsserverUpdateShapingBackpressure(t, l, ls);
}

/* The deadline, burst continuation and writer retry all own this slot. */
static void tlsserverWakeOutput(void *userdata)
{
    tlsserver_lstate_t *ls = userdata;
    tunnel_t           *t  = ls->tunnel;
    line_t             *l  = ls->line;
    if ((! tlsserverDrainShapedOutput(t, l, ls, false) || ! tlsserverScheduleShapedOutput(t, l, ls)) && ! l->aborting)
        tlsserverCloseLineFatal(t, l);
}

void tlsserverWireReady(tunnel_t *t, line_t *l)
{
    if (tunnelWriteDownstream(t, l) != kTunnelFlowProceed)
        return;
    tlsserver_lstate_t *ls = lineGetState(l, t);
    /* An inbound callback may have started draining a due prefix
     * before its timer fired. Finish that work on the writer wake. */
    if (ls->shaping_producer_paused)
        tlsserverWakeOutput(ls);
    else
        tunnelReleaseDownstreamInput(t, l);
}

bool tlsserverScheduleShapedOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->upstream_finished || ls->shaping_retired)
    {
        return true;
    }
    if (ls->resources_released || ! ls->shaping_output.initialized)
    {
        return false;
    }

    tlsserver_tstate_t *ts = tunnelGetState(t);
    if (tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state) &&
        tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return tlsserverTryRetireShaping(t, l, ls);
    }

    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    while (! tunnelWakePending(&ls->shaping_output_timer) && ! ls->shaping_retired &&
           ! tunnelOutputSealed(t, l, false) && ! tunnelRetryPending(t, l, false) &&
           ! tunnelWakePending(&ls->output_wake))
    {
        uint32_t delay_ms;
        if (! tlsrecordshapingOutputQueueNextDelay(&ls->shaping_output, wloopNowMonotonicMS(loop), &delay_ms))
            break;
        if (delay_ms == 0)
        {
            /* The ready prefix can have a delayed suffix. Recheck after the
             * handoff in case it retired the shaper or armed its own timer. */
            if (! tlsserverDrainShapedOutput(t, l, ls, false))
                return false;
            continue;
        }

        if (tunnelTimerArmDeadline(
                t, l, &ls->shaping_output_timer, delay_ms, kTunnelWakeOrdinary, tlsserverWakeOutput, ls))
            break;
        if (! ls->shaping_timer_failure_logged)
        {
            LOGW("TlsServer: record shaping timer admission rejected, draining queued ciphertext immediately");
            ls->shaping_timer_failure_logged = true;
        }
        tlsrecordshapingOutputQueueClearDelays(&ls->shaping_output);
        return tlsserverDrainShapedOutput(t, l, ls, false);
    }
    return true;
}
