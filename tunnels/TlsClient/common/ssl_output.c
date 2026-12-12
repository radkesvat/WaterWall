#include "structure.h"

#include "loggers/network_logger.h"

bool tlsclientDrainBioToBuffer(buffer_pool_t *pool, BIO *bio, sbuf_t **out)
{
    assert(pool != NULL && bio != NULL && out != NULL);
    *out = NULL;

    const size_t pending = BIO_ctrl_pending(bio);
    if (pending == 0)
    {
        return true;
    }

    /* The BIO read bound leaves room for aligned pool padding even on 32-bit targets. */
    if (pending > INT_MAX)
    {
        return false;
    }

    sbuf_t *buf = tlsbufferbioTake(bio);
    assert(buf != NULL);
    if (LIKELY(sbufGetLength(buf) == pending))
    {
        *out = buf;
        return true;
    }
    buf = sbufReserveSpace(buf, pending);

    size_t offset = sbufGetLength(buf);
    while (offset < pending)
    {
        const int n = BIO_read(bio, sbufGetMutablePtr(buf) + offset, (int) (pending - offset));
        if (n <= 0)
        {
            bufferpoolReuseBuffer(pool, buf);
            return false;
        }
        offset += (size_t) n;
    }

    if (BIO_ctrl_pending(bio) != 0)
    {
        bufferpoolReuseBuffer(pool, buf);
        return false;
    }

    sbufSetLength(buf, pending);
    *out = buf;
    return true;
}

bool tlsclientFlushSslOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    assert(t != NULL && l != NULL && ls != NULL && ls->wbio != NULL);
    BIO *wbio = ls->wbio;

    tlsclient_tstate_t *ts           = tunnelGetState(t);
    bool                shape_output = ts->record_shaping.enabled && ! ls->shaping_retired && ls->handshake_completed &&
                        SSL_version(ls->ssl) == TLS1_3_VERSION;

    while (true)
    {
        sbuf_t *ssl_buf = tlsbufferbioTake(wbio);
        if (ssl_buf != NULL)
        {
            if (shape_output)
            {
                char queue_error[kTlsRecordShapingErrorSize];
                if (! tlsrecordshapingOutputQueueFeed(
                        &ls->shaping_output, ssl_buf, wloopNowMS(getWorkerLoop(lineGetWID(l))), queue_error))
                {
                    LOGW("TlsClient: %s", queue_error);
                    return false;
                }
                continue;
            }

            if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, ssl_buf))
            {
                return false;
            }

            ls = lineGetState(l, t);
            if (ls->tunnel != t || ls->resources_released || ls->wbio != wbio)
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
        LOGW("TlsClient: failed to enqueue TLS record shaping metadata");
        return false;
    }

    char queue_error[kTlsRecordShapingErrorSize];
    if (! tlsrecordshapingOutputQueueFinishFeed(&ls->shaping_output, queue_error))
    {
        LOGW("TlsClient: %s", queue_error);
        return false;
    }

    size_t queued = tlsrecordshapingOutputQueueBytes(&ls->shaping_output);
    if (queued > ls->shaping_state.maximum_queued_ciphertext_bytes)
    {
        ls->shaping_state.maximum_queued_ciphertext_bytes = queued;
    }

    bool force = ls->upstream_finished || queued >= kTlsRecordShapingQueueHardLimit;
    if (! tlsclientDrainShapedOutput(t, l, ls, force))
    {
        return false;
    }

    /* A pressure callback can release TLS resources on the live association. */
    if (ls->resources_released)
    {
        return false;
    }
    if (ls->shaping_retired)
    {
        return true;
    }
    if (tlsrecordshapingOutputQueueBytes(&ls->shaping_output) >= kTlsRecordShapingQueueHardLimit)
    {
        LOGW("TlsClient: TLS output refused: record shaping queue remains at its hard limit "
             "(queued_ciphertext_bytes=%zu, limit_bytes=%u)",
             tlsrecordshapingOutputQueueBytes(&ls->shaping_output),
             (unsigned) kTlsRecordShapingQueueHardLimit);
        return false;
    }
    return tlsclientScheduleShapedOutput(t, l, ls);
}
