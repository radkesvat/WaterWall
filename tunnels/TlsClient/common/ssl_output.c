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

bool tlsclientSendWire(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, sbuf_t *buf, bool independent)
{
    /* During takeover, protocol output and owner controls must enter the
     * same upstream FIFO. A queued owner write has not reached next yet. */
    if (ls->takeover_phase == kTlsClientTakeoverDrain)
        tunnelUpstreamPayload(t, l, buf);
    else
        tunnelNextUpstreamPayload(t, l, buf);
    return ! independent || (lineCanStartWork(l, t) && ! ls->resources_released);
}

bool tlsclientFlushSslOutput(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, bool independent)
{
    assert(t != NULL && l != NULL && ls != NULL && ls->wbio != NULL);
    BIO *wbio = ls->wbio;

    tlsclient_tstate_t *ts           = tunnelGetState(t);
    bool                shape_output = ts->record_shaping.enabled && ! ls->shaping_retired && ls->handshake_completed &&
                        SSL_version(ls->ssl) == TLS1_3_VERSION;

    sbuf_t *ssl_buf;
    while ((ssl_buf = tlsbufferbioTake(wbio)) != NULL)
    {
        /* Encryption reserves room for a full record. Queues charge that room, so
         * a run of short records would reach their limit with little data queued. */
        ssl_buf = bufferpoolCompactShort(lineGetBufferPool(l), ssl_buf);
        if (shape_output)
        {
            char queue_error[kTlsRecordShapingErrorSize];
            if (! tlsrecordshapingOutputQueueFeed(
                    &ls->shaping_output, ssl_buf, wloopNowMonotonicMS(getWorkerLoop(lineGetWID(l))), queue_error))
            {
                LOGW("TlsClient: %s", queue_error);
                return false;
            }
            continue;
        }

        if (! tlsclientSendWire(t, l, ls, ssl_buf, independent) || ls->wbio != wbio)
            return false;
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

    ls->shaping_state.maximum_queued_ciphertext_bytes =
        max(ls->shaping_state.maximum_queued_ciphertext_bytes, tlsrecordshapingOutputQueueBytes(&ls->shaping_output));
    /* Takeover forbids delays and must submit protocol records before
     * returning control to the owner. Its controls use the same TLS slot. */
    const bool force = ls->upstream_finished || ls->takeover_phase == kTlsClientTakeoverDrain;
    if (! tlsclientDrainShapedOutput(t, l, ls, force, independent))
        return false;
    return tlsclientScheduleShapedOutput(t, l, ls, independent);
}
