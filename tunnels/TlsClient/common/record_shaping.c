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
    if (ls->shaping_output_timer == NULL)
    {
        return;
    }
    weventSetUserData(ls->shaping_output_timer, NULL);
    wtimerDelete(ls->shaping_output_timer);
    ls->shaping_output_timer = NULL;
}

bool tlsclientUpdateSourcePressure(tunnel_t *t, line_t *l)
{
    tlsclient_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
    {
        return true;
    }
    bool paused = ls->shaping_producer_paused || ls->plaintext_producer_paused || ls->next_paused;
    if (paused == ls->source_paused)
    {
        return true;
    }
    ls->source_paused = paused;
    if (UNLIKELY(paused ? ! lineCallWithRef(l, tunnelPrevDownStreamPause, t)
                        : ! lineCallWithRef(l, tunnelPrevDownStreamResume, t)))
    {
        return false;
    }
    ls = lineGetState(l, t);
    return ls->tunnel == t;
}

static bool tlsclientTryRetireShaping(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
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

    return tlsclientUpdateSourcePressure(t, l);
}

static bool tlsclientUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    tlsclient_tstate_t *ts     = tunnelGetState(t);
    size_t              queued = tlsrecordshapingOutputQueueBytes(&ls->shaping_output);

    if (tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state))
    {
        if (queued == 0 && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        {
            return tlsclientTryRetireShaping(t, l, ls);
        }
        ls->shaping_producer_paused = true;
    }
    else if (! ls->shaping_producer_paused && queued >= kTlsRecordShapingQueueHighWatermark)
    {
        ls->shaping_producer_paused = true;
    }
    else if (ls->shaping_producer_paused && queued <= kTlsRecordShapingQueueLowWatermark)
    {
        ls->shaping_producer_paused = false;
    }
    return tlsclientUpdateSourcePressure(t, l);
}

bool tlsclientDrainShapedOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool force)
{
    if (ls->shaping_retired)
    {
        return true;
    }
    if (ls->resources_released || ! ls->shaping_output.initialized)
    {
        return false;
    }

    uint64_t now_ms = wloopNowMS(getWorkerLoop(lineGetWID(l)));
    while (true)
    {
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
        {
            break;
        }

        if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, record))
        {
            return false;
        }

        ls = lineGetState(l, t);
        if (ls->tunnel != t || ls->resources_released)
        {
            return false;
        }
        if (ls->shaping_retired)
        {
            return true;
        }
        now_ms = wloopNowMS(getWorkerLoop(lineGetWID(l)));
    }
    return tlsclientUpdateShapingBackpressure(t, l, ls);
}

static void tlsclientShapingOutputTimerCallback(wtimer_t *timer)
{
    tlsclient_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->shaping_output_timer == timer);

    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    assert(t != NULL && l != NULL && lineIsAlive(l) && ! ls->resources_released);

    ls->shaping_output_timer = NULL;

    lineRef(l);
    if (! tlsclientDrainShapedOutput(t, l, ls, false))
    {
        if (lineIsAlive(l))
        {
            bool state_is_active = ((tlsclient_lstate_t *) lineGetState(l, t))->tunnel == t;
            lineUnref(l);
            if (state_is_active)
            {
                tlsclientCloseLineBidirectional(t, l);
            }
            return;
        }
        lineUnref(l);
        return;
    }

    if (UNLIKELY(! tlsclientDrainPendingPlaintext(t, l)))
    {
        lineUnref(l);
        return;
    }
    ls = lineGetState(l, t);
    if (! tlsclientScheduleShapedOutput(t, l, ls))
    {
        if (lineIsAlive(l))
        {
            bool state_is_active = ((tlsclient_lstate_t *) lineGetState(l, t))->tunnel == t;
            lineUnref(l);
            if (state_is_active)
            {
                tlsclientCloseLineBidirectional(t, l);
            }
            return;
        }
    }
    lineUnref(l);
}

bool tlsclientScheduleShapedOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    if (ls->upstream_finished)
    {
        return true;
    }

    if (ls->shaping_retired)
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
        return tlsclientTryRetireShaping(t, l, ls);
    }

    if (ls->shaping_output_timer != NULL || tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
    {
        return true;
    }

    uint32_t delay_ms = 0;
    if (! tlsrecordshapingOutputQueueNextDelay(
            &ls->shaping_output, wloopNowMS(getWorkerLoop(lineGetWID(l))), &delay_ms))
    {
        return true;
    }
    if (delay_ms == 0)
    {
        return tlsclientDrainShapedOutput(t, l, ls, false);
    }

    ls->shaping_output_timer =
        wtimerAdd(getWorkerLoop(lineGetWID(l)), tlsclientShapingOutputTimerCallback, delay_ms, 1);
    if (ls->shaping_output_timer != NULL)
    {
        weventSetUserData(ls->shaping_output_timer, ls);
        return true;
    }

    if (! ls->shaping_timer_failure_logged)
    {
        LOGW("TlsClient: record shaping timer admission rejected; draining queued ciphertext immediately");
        ls->shaping_timer_failure_logged = true;
    }
    return tlsclientDrainShapedOutput(t, l, ls, true);
}
