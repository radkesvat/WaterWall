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
    buffer_pool_t *pool     = lineGetBufferPool(l);
    sbuf_t        *data_buf = NULL;
    while (true)
    {
        /* Queues charge the allocation, not the bytes in it. Gather short
         * records, or one read of them can use up a blocked line's budget. */
        if (data_buf == NULL)
            data_buf = bufferpoolGetBestFit(pool, SSL3_RT_MAX_PLAIN_LENGTH, bufferpoolGetLargeBufferPadding(pool));
        const size_t filled = sbufGetLength(data_buf);
        const size_t room   = sbufGetTailroom(data_buf);
        const int    n      = SSL_read(ls->ssl, sbufGetMutablePtr(data_buf) + filled, (int) room);
        if (n <= 0)
        {
            const int error = SSL_get_error(ls->ssl, n);
            if (filled != 0)
                tunnelPrevDownstreamPayload(t, l, data_buf);
            else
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

        sbufSetLength(data_buf, filled + (size_t) n);
        if ((size_t) n == room)
        {
            tunnelPrevDownstreamPayload(t, l, data_buf);
            data_buf = NULL;
        }
    }
}

void tlsclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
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
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }

    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (UNLIKELY(! ls->handshake_completed))
    {
        const tlsclient_handshake_result_t result = tlsclientConsumeHandshake(t, l, ls, buf);
        if (result == kTlsClientHandshakeFailed)
            goto failed;
        if (result != kTlsClientHandshakeComplete || ts->handshake_takeover_enabled)
            return;
    }
    else if (UNLIKELY(! tlsclientFeedCiphertext(ls, buf)))
    {
        goto failed;
    }

    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls, false)))
        goto failed;

    switch (readDecryptedData(t, l, ls))
    {
    case kTlsClientReadClosed:
        return;
    case kTlsClientReadFailed:
        goto failed;
    case kTlsClientReadIdle:
        break;
    }

    /* Inbound traffic can retire shaping and reopen a held input. */
    if (UNLIKELY(! tlsclientFlushSslOutput(t, l, ls, false)))
        goto failed;

    return;

failed:
    LOGD("TlsClient: downstream TLS processing failed");
    if (! ls->resources_released)
        tlsclientLogSSLState(ls);
    /* Owner rejection is a negotiation outcome. Preserve the final
     * handshake flight unless startup data is already owed. */
    if ((ls->handshake_completed && ls->takeover_phase != kTlsClientTakeoverRejected) ||
        tunnelReceiverPayloadPending(t, l, true))
        tunnelFailLine(t, l);
    else
        tlsclientCloseLineBidirectional(t, l);
}
