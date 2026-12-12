#include "structure.h"

#include "loggers/network_logger.h"

enum tlsclient_read_result_e
{
    kTlsClientReadIdle,
    kTlsClientReadClosed,
    kTlsClientReadFailed,
};

static enum tlsclient_read_result_e readDecryptedData(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (true)
    {
        sbuf_t *data_buf = bufferpoolGetBestFit(pool, SSL3_RT_MAX_PLAIN_LENGTH, bufferpoolGetLargeBufferPadding(pool));
        const int avail  = (int) sbufGetWritableCapacity(data_buf);
        const int n      = SSL_read(ls->ssl, sbufGetMutablePtr(data_buf), avail);
        if (n <= 0)
        {
            const int error = SSL_get_error(ls->ssl, n);
            lineReuseBuffer(l, data_buf);
            if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
                return kTlsClientReadIdle;
            if (error == SSL_ERROR_ZERO_RETURN)
            {
                /* A peer close_notify ends this line without a reply. */
                tlsclientCloseLineBidirectional(t, l);
                return kTlsClientReadClosed;
            }
            tlsclientLogReadFailure(error);
            return kTlsClientReadFailed;
        }

        sbufSetLength(data_buf, n);
        tunnelPrevDownStreamPayload(t, l, data_buf);
        if (! lineIsAlive(l) || ls->tunnel != t || ls->resources_released)
            return kTlsClientReadClosed;
    }
}

void tlsclientTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    tlsclient_lstate_t *ls = lineGetState(l, t);

    if (ls->upstream_finished)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->takeover_phase == kTlsClientTakeoverDrain || ls->takeover_phase == kTlsClientTakeoverPassthrough)
    {
        tunnelPrevDownStreamPayload(t, l, buf);
        return;
    }

    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    lineRef(l);
    if (UNLIKELY(! ls->handshake_completed))
    {
        const tlsclient_handshake_result_t result = tlsclientConsumeHandshake(t, l, ls, buf);
        if (result == kTlsClientHandshakeFailed)
            goto failed;
        if (result != kTlsClientHandshakeComplete || ts->handshake_takeover_enabled)
            goto done;
    }
    else if (UNLIKELY(! tlsclientFeedCiphertext(ls, buf)))
    {
        goto failed;
    }

    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls)))
        goto failed;

    switch (readDecryptedData(t, l, ls))
    {
    case kTlsClientReadClosed:
        goto done;
    case kTlsClientReadFailed:
        goto failed;
    case kTlsClientReadIdle:
        break;
    }

    /* Input can retire shaping and cancel its timer. Drain ready plaintext
     * here too, so that retirement cannot strand the paused source. */
    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls) || ! tlsclientDrainPendingPlaintext(t, l)))
        goto failed;

done:
    lineUnref(l);
    return;

failed:
    if (lineIsAlive(l) && ls->tunnel == t && ! ls->resources_released)
    {
        LOGD("TlsClient: downstream TLS processing failed");
        tlsclientLogSSLState(ls);
        tlsclientCloseLineBidirectional(t, l);
    }
    lineUnref(l);
}
