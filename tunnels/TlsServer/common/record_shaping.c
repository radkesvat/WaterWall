#include "structure.h"

#include "loggers/network_logger.h"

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
    if (ls->shaping_output_timer == NULL)
    {
        return;
    }

    weventSetUserData(ls->shaping_output_timer, NULL);
    wtimerDelete(ls->shaping_output_timer);
    ls->shaping_output_timer = NULL;
}

static bool tlsserverShapingStateIsActive(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    return ls->tunnel == t && ! ls->resources_released;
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

    bool release_producer_pause = ls->shaping_producer_paused;
    ls->shaping_retired         = true;
    ls->shaping_producer_paused = false;
    tlsrecordshapingOutputQueueDestroy(&ls->shaping_output);

    if (ls->verbose)
    {
        LOGD("TlsServer: configured TLS 1.3 record shaping scope drained; output shaper retired");
    }

    if (release_producer_pause && ! ls->prev_paused)
    {
        if (! lineCallWithRef(l, tunnelNextUpStreamResume, t))
        {
            return false;
        }
        return tlsserverShapingStateIsActive(t, l);
    }
    return true;
}

static bool tlsserverUpdateShapingBackpressure(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts     = tunnelGetState(t);
    size_t              queued = tlsrecordshapingOutputQueueBytes(&ls->shaping_output);

    if (tlsrecordshapingScopeIsExhausted(&ts->record_shaping, &ls->shaping_state))
    {
        if (queued == 0 && tlsrecordshapingOutputQueueIsEmpty(&ls->shaping_output))
        {
            return tlsserverTryRetireShaping(t, l, ls);
        }

        if (! ls->shaping_producer_paused)
        {
            ls->shaping_producer_paused = true;
            if (! ls->upstream_finished)
            {
                if (! lineCallWithRef(l, tunnelNextUpStreamPause, t))
                {
                    return false;
                }
                return tlsserverShapingStateIsActive(t, l);
            }
        }
        return true;
    }

    if (! ls->shaping_producer_paused && queued >= kTlsRecordShapingQueueHighWatermark)
    {
        ls->shaping_producer_paused = true;
        if (! ls->upstream_finished)
        {
            if (! lineCallWithRef(l, tunnelNextUpStreamPause, t))
            {
                return false;
            }
            return tlsserverShapingStateIsActive(t, l);
        }
        return true;
    }

    if (ls->shaping_producer_paused && queued <= kTlsRecordShapingQueueLowWatermark)
    {
        ls->shaping_producer_paused = false;
        if (! ls->upstream_finished && ! ls->prev_paused)
        {
            if (! lineCallWithRef(l, tunnelNextUpStreamResume, t))
            {
                return false;
            }
            return tlsserverShapingStateIsActive(t, l);
        }
    }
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

    uint64_t now_ms = wloopNowMS(getWorkerLoop(lineGetWID(l)));
    while (true)
    {
        sbuf_t *record = tlsrecordshapingOutputQueuePopReady(&ls->shaping_output, now_ms, force);
        if (record == NULL)
        {
            break;
        }

        if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, record))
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

    return tlsserverUpdateShapingBackpressure(t, l, ls);
}

static void tlsserverShapingOutputTimerCallback(wtimer_t *timer)
{
    tlsserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->shaping_output_timer == timer);

    tunnel_t *t = ls->tunnel;
    line_t   *l = ls->line;
    assert(t != NULL && l != NULL && lineIsAlive(l) && ! ls->resources_released);

    ls->shaping_output_timer = NULL;

    lineRef(l);
    if (! tlsserverDrainShapedOutput(t, l, ls, false))
    {
        if (lineIsAlive(l))
        {
            bool state_is_active = ((tlsserver_lstate_t *) lineGetState(l, t))->tunnel == t;
            lineUnref(l);
            if (state_is_active)
            {
                tlsserverCloseLineFatal(t, l);
            }
            return;
        }
        lineUnref(l);
        return;
    }

    ls = lineGetState(l, t);
    if (! tlsserverScheduleShapedOutput(t, l, ls))
    {
        if (lineIsAlive(l))
        {
            bool state_is_active = ((tlsserver_lstate_t *) lineGetState(l, t))->tunnel == t;
            lineUnref(l);
            if (state_is_active)
            {
                tlsserverCloseLineFatal(t, l);
            }
            return;
        }
    }
    lineUnref(l);
}

bool tlsserverScheduleShapedOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    if (ls->shaping_retired)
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
        return tlsserverDrainShapedOutput(t, l, ls, false);
    }

    ls->shaping_output_timer =
        wtimerAdd(getWorkerLoop(lineGetWID(l)), tlsserverShapingOutputTimerCallback, delay_ms, 1);
    if (ls->shaping_output_timer != NULL)
    {
        weventSetUserData(ls->shaping_output_timer, ls);
        return true;
    }

    if (! ls->shaping_timer_failure_logged)
    {
        LOGW("TlsServer: record shaping timer admission rejected; draining queued ciphertext immediately");
        ls->shaping_timer_failure_logged = true;
    }
    return tlsserverDrainShapedOutput(t, l, ls, true);
}
