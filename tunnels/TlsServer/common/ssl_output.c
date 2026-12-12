#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverFlushSslOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    assert(ls->ssl != NULL && ! ls->resources_released);
    tlsserver_tstate_t *ts   = tunnelGetState(t);
    BIO                *wbio = SSL_get_wbio(ls->ssl);
    assert(wbio != NULL);

    bool shape_output = ts->record_shaping.enabled && ! ls->shaping_retired && ls->handshake_completed &&
                        SSL_version(ls->ssl) == TLS1_3_VERSION;

    while (true)
    {
        sbuf_t *ssl_buf = tlsbufferbioTake(wbio);
        if (ssl_buf != NULL)
        {
            if (ls->verbose)
            {
                LOGD("TlsServer: worker %u flushing %zu TLS bytes downstream",
                     (unsigned int) lineGetWID(l),
                     sbufGetLength(ssl_buf));
            }
            if (shape_output)
            {
                char queue_error[kTlsRecordShapingErrorSize];
                if (! tlsrecordshapingOutputQueueFeed(
                        &ls->shaping_output, ssl_buf, wloopNowMS(getWorkerLoop(lineGetWID(l))), queue_error))
                {
                    LOGW("TlsServer: %s", queue_error);
                    return false;
                }
                continue;
            }

            if (! lineCallWithRefWithBuf(l, tunnelPrevDownStreamPayload, t, ssl_buf))
            {
                LOGW("TlsServer: line closed while flushing TLS bytes downstream");
                return false;
            }

            ls = lineGetState(l, t);
            if (ls->tunnel != t || ls->resources_released || ls->ssl == NULL || SSL_get_wbio(ls->ssl) != wbio)
            {
                return false;
            }
            continue;
        }

        break;
    }

    if (! shape_output)
    {
        return true;
    }
    if (ls->shaping_metadata_error)
    {
        LOGW("TlsServer: failed to enqueue TLS record shaping metadata");
        return false;
    }

    char queue_error[kTlsRecordShapingErrorSize];
    if (! tlsrecordshapingOutputQueueFinishFeed(&ls->shaping_output, queue_error))
    {
        LOGW("TlsServer: %s", queue_error);
        return false;
    }

    size_t queued = tlsrecordshapingOutputQueueBytes(&ls->shaping_output);
    if (queued > ls->shaping_state.maximum_queued_ciphertext_bytes)
    {
        ls->shaping_state.maximum_queued_ciphertext_bytes = queued;
    }

    /* Terminal handoff preserves FIFO and record bytes, but never waits for a
     * shaping deadline after the cleartext side has finished. */
    bool force = ls->upstream_finished || queued >= kTlsRecordShapingQueueHardLimit;
    if (! tlsserverDrainShapedOutput(t, l, ls, force))
    {
        return false;
    }

    /* A successful drain preserves the TLS association and either keeps or retires its shaping queue. */
    if (ls->shaping_retired)
    {
        return true;
    }
    if (tlsrecordshapingOutputQueueBytes(&ls->shaping_output) >= kTlsRecordShapingQueueHardLimit)
    {
        LOGW("TlsServer: TLS output refused: record shaping queue remains at its hard limit "
             "(queued_ciphertext_bytes=%zu, limit_bytes=%u)",
             tlsrecordshapingOutputQueueBytes(&ls->shaping_output),
             (unsigned) kTlsRecordShapingQueueHardLimit);
        return false;
    }
    return tlsserverScheduleShapedOutput(t, l, ls);
}
