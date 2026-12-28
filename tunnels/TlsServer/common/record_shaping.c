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
    wtimerDeleteAndClear(&ls->shaping_output_timer);
}

static void tlsserverContinueOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent);

/* Timer and loop callbacks can lose the slot during replay. The WW
 * writer wake below enters in a protected frame on this same line. */
static void tlsserverWakeOutput(void *userdata)
{
    tlsserver_lstate_t *ls = userdata;
    line_t             *l  = ls->line;
    if (! tunnelDispatchAdmitCallback(l, ls->tunnel))
        return;
    lineRef(l);
    tlsserverContinueOutput(ls->tunnel, l, ls, true);
    lineUnref(l);
}

static void tlsserverYieldOutput(tlsserver_lstate_t *ls)
{
    /* A duplicate keeps its place. Quiescence detaches the wake and
     * leaves the bounded backlog with this slot for cleanup. */
    discard wloopDefer(getWorkerLoop(lineGetWID(ls->line)), &ls->output_wake, tlsserverWakeOutput, ls);
}

/* Keep the service greeting behind a pending ticket handoff even if
 * the wire has no hold. The writer retry wakes this parked grant. */
static tunnel_readiness_t checkPlaintext(tunnel_t *t, line_t *l, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard buf;
    discard plan;
    if (((const tlsserver_lstate_t *) lineGetState(l, t))->fallback_mode)
        return kPayloadReady;
    return tunnelRetryPending(t, l, false) || tunnelConsumerPaused(t, l, false) ? kPayloadBlocked : kPayloadReady;
}

static void parkPlaintext(tunnel_t *t, line_t *l, const tunnel_payload_plan_t *plan)
{
    discard                 plan;
    const tunnel_progress_t progress = tunnelWriteDownstream(t, l);
    if (progress != kTunnelFlowWaiting)
        tunnelWakePayload(t, l, false);
}

const tunnel_payload_admission_t tlsserverPlaintextAdmission = {.check = checkPlaintext, .park = parkPlaintext};

static bool tlsserverSetShapingPressure(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool pause, bool independent)
{
    if (pause == ls->shaping_producer_paused || ls->upstream_finished)
        return true;
    ls->shaping_producer_paused = pause;
    if (pause)
        tunnelHoldDownstreamInput(t, l);
    else if (! tunnelRetryPending(t, l, false))
        tunnelReleaseDownstreamInput(t, l);
    return ! independent || (lineCanStartWork(l, t) && ! ls->resources_released);
}

static bool tlsserverTryRetireShaping(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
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

    return tlsserverSetShapingPressure(t, l, ls, false, independent);
}

static bool tlsserverUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
{
    const tlsserver_tstate_t *ts        = tunnelGetState(t);
    const bool                exhausted = tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state);
    if (exhausted && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        return tlsserverTryRetireShaping(t, l, ls, independent);

    /* After the final shaped record, keep later writes behind its deadline. */
    const bool pause =
        exhausted || tunnelRetryPending(t, l, false) ||
        (wloopDeferPending(&ls->output_wake) && ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output)) ||
        tlsrecordshapingOutputQueueShouldPause(&ls->shaping_output, ls->shaping_producer_paused);
    return tlsserverSetShapingPressure(t, l, ls, pause, independent);
}

bool tlsserverDrainShapedOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool force, bool independent)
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
    for (size_t sent = 0; force || (! wloopDeferPending(&ls->output_wake) && ! tunnelRetryPending(t, l, false)); ++sent)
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
                tlsserverYieldOutput(ls);
                break;
            }
            const tunnel_progress_t progress = tunnelWriteDownstream(t, l);
            /* A wire-side Finish can seal this edge after the previous
             * handoff. Its cleanup owns the undeliverable suffix. */
            if (progress == kTunnelFlowStopped)
                return tunnelOutputSealed(t, l, false);
            if (progress == kTunnelFlowWaiting)
            {
                if (! tlsserverSetShapingPressure(t, l, ls, true, independent))
                    return false;
                break;
            }
            if (head == NULL)
                break;
        }
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
            break;
        tunnelPrevDownstreamPayload(t, l, record);
        if (independent && (! lineCanStartWork(l, t) || ls->resources_released))
            return false;
        if (ls->shaping_retired)
            return true;
    }
    return tlsserverUpdateShapingBackpressure(t, l, ls, independent);
}

static void tlsserverContinueOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
{
    if ((! tlsserverDrainShapedOutput(t, l, ls, false, independent) ||
         ! tlsserverScheduleShapedOutput(t, l, ls, independent)) &&
        lineCanStartWork(l, t) && ! ls->resources_released)
        tlsserverCloseLineFatal(t, l);
}

void tlsserverWireReady(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t     *ls       = lineGetState(l, t);
    const tunnel_progress_t progress = tunnelWriteDownstream(t, l);
    if (progress == kTunnelFlowWaiting)
        return;
    tunnelWakePayload(t, l, false);
    if (progress == kTunnelFlowStopped)
        return;
    /* An inbound callback may have started draining a due prefix
     * before its timer fired. Finish that work on the writer wake. */
    if (ls->shaping_producer_paused)
        tlsserverContinueOutput(t, l, ls, false);
    else
        tunnelReleaseDownstreamInput(t, l);
}

static void tlsserverShapingOutputTimerCallback(wtimer_t *timer)
{
    tlsserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->shaping_output_timer == timer);
    ls->shaping_output_timer = NULL;
    tlsserverWakeOutput(ls);
}

bool tlsserverScheduleShapedOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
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
        return tlsserverTryRetireShaping(t, l, ls, independent);
    }

    wloop_t *loop = getWorkerLoop(lineGetWID(l));
    while (ls->shaping_output_timer == NULL && ! ls->shaping_retired && ! tunnelOutputSealed(t, l, false) &&
           ! tunnelRetryPending(t, l, false) && ! wloopDeferPending(&ls->output_wake) && ! wloopIsQuiescing(loop))
    {
        uint32_t delay_ms;
        if (! tlsrecordshapingOutputQueueNextDelay(&ls->shaping_output, wloopNowMonotonicMS(loop), &delay_ms))
            break;
        if (delay_ms == 0)
        {
            /* The ready prefix can have a delayed suffix. Recheck after the
             * handoff in case it retired the shaper or armed its own timer. */
            if (! tlsserverDrainShapedOutput(t, l, ls, false, independent))
                return false;
            continue;
        }

        ls->shaping_output_timer = wtimerAddDeadline(loop, tlsserverShapingOutputTimerCallback, delay_ms);
        if (ls->shaping_output_timer != NULL)
        {
            weventSetUserData(ls->shaping_output_timer, ls);
            break;
        }
        if (! ls->shaping_timer_failure_logged)
        {
            LOGW("TlsServer: record shaping timer admission rejected, draining queued ciphertext immediately");
            ls->shaping_timer_failure_logged = true;
        }
        tlsrecordshapingOutputQueueClearDelays(&ls->shaping_output);
        return tlsserverDrainShapedOutput(t, l, ls, false, independent);
    }
    return true;
}
