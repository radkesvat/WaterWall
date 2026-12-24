#include "structure.h"

#include "loggers/network_logger.h"

bool tlsserverFlushSslOutput(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, bool independent)
{
    assert(ls->ssl != NULL && ! ls->resources_released);
    tlsserver_tstate_t *ts   = tunnelGetState(t);
    BIO                *wbio = SSL_get_wbio(ls->ssl);
    assert(wbio != NULL);

    bool shape_output = ts->record_shaping.enabled && ! ls->shaping_retired && ls->handshake_completed &&
                        SSL_version(ls->ssl) == TLS1_3_VERSION;

    sbuf_t *ssl_buf;
    while ((ssl_buf = tlsbufferbioTake(wbio)) != NULL)
    {
        /* Encryption reserves room for a full record. Queues charge that room, so
         * a run of short records would reach their limit with little data queued. */
        ssl_buf = bufferpoolCompactShort(lineGetBufferPool(l), ssl_buf);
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
                    &ls->shaping_output, ssl_buf, wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l))), queue_error))
            {
                LOGW("TlsServer: %s", queue_error);
                return false;
            }
            continue;
        }

        tunnelPrevDownstreamPayload(t, l, ssl_buf);
        if (independent && (! lineCanStartWork(l, t) || ls->resources_released || SSL_get_wbio(ls->ssl) != wbio))
            return false;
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

    ls->shaping_state.maximum_queued_ciphertext_bytes =
        max(ls->shaping_state.maximum_queued_ciphertext_bytes, tlsrecordshapingOutputQueueBytes(&ls->shaping_output));
    /* Only a terminal handoff may bypass the ordinary release deadlines. */
    if (! tlsserverDrainShapedOutput(t, l, ls, ls->upstream_finished, independent))
        return false;
    return tlsserverScheduleShapedOutput(t, l, ls, independent);
}
