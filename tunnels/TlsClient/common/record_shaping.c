#include "structure.h"

#include "loggers/network_logger.h"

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
    wtimerDeleteAndClear(&ls->shaping_output_timer);
}

static void tlsclientContinueOutput(void *userdata);

void tlsclientYieldOutput(tlsclient_lstate_t *ls)
{
    /* A duplicate wake keeps its original place. Quiescence detaches
     * the wake and leaves accepted records with the slot for Finish. */
    discard wloopDefer(getWorkerLoop(lineGetWID(ls->line)), &ls->output_wake, tlsclientContinueOutput, ls);
}

bool tlsclientUpdateSourcePressure(tunnel_t *t, line_t *l, bool independent)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
        return true;
    const bool paused = ls->shaping_producer_paused || ls->plaintext_producer_paused || ls->next_paused;
    if (paused == ls->source_paused)
        return true;
    /* A final ciphertext write can have a queued Pause. */
    if (! paused && tunnelDispatchHasFeedback(l))
    {
        tlsclientYieldOutput(ls);
        return true;
    }
    ls->source_paused = paused;
    if (paused)
        tunnelPrevDownStreamPause(t, l);
    else
        tunnelPrevDownStreamResume(t, l);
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

    ls->shaping_retired         = true;
    ls->shaping_producer_paused = false;
    tlsrecordshapingOutputQueueDestroy(&ls->shaping_output);

    if (ls->ssl != NULL && ! SSL_set_tls13_record_padding_callback(ls->ssl, NULL, NULL, 0) && ls->verbose)
    {
        LOGW("TlsClient: could not clear the retired TLS 1.3 record padding callback");
    }
    if (ls->verbose)
    {
        LOGD("TlsClient: configured TLS 1.3 record shaping scope drained; output shaper retired");
    }

    return tlsclientUpdateSourcePressure(t, l, independent);
}

static bool tlsclientUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    const tlsclient_tstate_t *ts        = tunnelGetState(t);
    const bool                exhausted = tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state);
    if (exhausted && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        return tlsclientTryRetireShaping(t, l, ls, independent);

    /* After the final shaped record, keep later writes behind its deadline. */
    const bool pause =
        exhausted || tlsrecordshapingOutputQueueShouldPause(&ls->shaping_output, ls->shaping_producer_paused);
    ls->shaping_producer_paused = pause;
    return tlsclientUpdateSourcePressure(t, l, independent);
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

    uint64_t now_ms = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    while (true)
    {
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
        {
            break;
        }

        if (! tlsclientSendWire(t, l, ls, record, independent))
            return false;
        if (ls->shaping_retired)
            return true;
        if (! force && tunnelDispatchHasFeedback(l) && ! tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        {
            tlsclientYieldOutput(ls);
            break;
        }
        now_ms = wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l)));
    }
    return tlsclientUpdateShapingBackpressure(t, l, ls, independent);
}

static void tlsclientContinueOutput(void *userdata)
{
    tlsclient_lstate_t *ls = userdata;
    tunnel_t           *t  = ls->tunnel;
    line_t             *l  = ls->line;
    if (! lineCanStartWork(l, t))
        return;
    if (! tunnelDispatchCanStartBatch(l))
    {
        tlsclientYieldOutput(ls);
        return;
    }
    lineRef(l);
    const bool ok = (! ls->shaping_output.initialized || tlsclientDrainShapedOutput(t, l, ls, false, true)) &&
                    tlsclientDrainPendingPlaintext(t, l, true) &&
                    (! ls->shaping_output.initialized || tlsclientScheduleShapedOutput(t, l, ls, true));
    if (! ok && lineCanStartWork(l, t) && ! ls->resources_released)
        tlsclientCloseLineBidirectional(t, l);
    lineUnref(l);
}

static void tlsclientShapingOutputTimerCallback(wtimer_t *timer)
{
    tlsclient_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->shaping_output_timer == timer);
    ls->shaping_output_timer = NULL;
    tlsclientContinueOutput(ls);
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
    while (ls->shaping_output_timer == NULL && ! ls->shaping_retired && ! wloopDeferPending(&ls->output_wake))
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

        ls->shaping_output_timer = wtimerAddDeadline(loop, tlsclientShapingOutputTimerCallback, delay_ms);
        if (ls->shaping_output_timer != NULL)
        {
            weventSetUserData(ls->shaping_output_timer, ls);
            break;
        }
        if (! ls->shaping_timer_failure_logged)
        {
            LOGW("TlsClient: record shaping timer admission rejected, draining queued ciphertext immediately");
            ls->shaping_timer_failure_logged = true;
        }
        return tlsclientDrainShapedOutput(t, l, ls, true, independent);
    }
    return true;
}
