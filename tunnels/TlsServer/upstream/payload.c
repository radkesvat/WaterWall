#include "structure.h"

#include "loggers/network_logger.h"

/* Keep the original transcript in WW while OpenSSL can still select
 * fallback. Only fresh bytes are fed to the BIO, even after a split probe. */
static sbuf_t *tlsserverTakeWire(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls, input_t *input)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    if (ls->tls_committed || ! ts->fallback_tunnel)
        return inputTake(input);

    stream_input_t *stream   = inputStream(input);
    const sbuf_t   *fresh    = streamArrival(stream);
    const size_t    length   = sbufGetLength(fresh);
    const size_t    previous = streamAvailable(stream) - length;
    if (length == 0)
    {
        streamDiscardEmpty(stream);
        return NULL;
    }

    if (! ls->fallback_probe_tls_like)
    {
        /* Only a lone 0x16 can precede this arrival before classification. */
        const uint8_t *bytes = sbufGetRawPtr(fresh);
        assert(previous <= 1);
        if (previous ? bytes[0] != 3 : bytes[0] != 0x16 || (length >= 2 && bytes[1] != 3))
        {
            discard tlsserverStartFallback(t, l, ls);
            return NULL;
        }
        ls->fallback_probe_tls_like = previous + length >= 2;
    }

    if (ls->fallback_probe_tls_like && ! ts->expected_sni)
    {
        /* The first byte, if split, is already in OpenSSL's reader. */
        if (previous)
            streamConsume(stream, previous);
        return inputTake(input);
    }

    if (streamAvailable(stream) > kTlsServerMaxFallbackPendingBytes)
    {
        LOGW("TlsServer: closing connection: pre-routing ClientHello retention limit exceeded "
             "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u)",
             previous,
             length,
             (unsigned) kTlsServerMaxFallbackPendingBytes);
        tlsserverCloseLineFatal(t, l);
        return NULL;
    }
    sbuf_t *trial = bufferpoolGetBestFit(lineGetBufferPool(l), length, 0);
    sbufAppendBytesInPlace(trial, sbufGetRawPtr(fresh), length);
    streamDiscardEmpty(stream);
    return trial;
}

static bool tlsserverReadDecryptedData(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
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
        if (n > 0)
        {
            sbufSetLength(data_buf, filled + (size_t) n);
            if (ls->verbose)
            {
                LOGD("TlsServer: worker %u decrypted %d TLS application bytes", (unsigned int) lineGetWID(l), n);
            }

            if (! tlsserverFlushSslOutput(t, l, ls))
            {
                bufferpoolReuseBuffer(pool, data_buf);
                return false;
            }
            if ((size_t) n == room)
            {
                tunnelNextUpstreamPayload(t, l, data_buf);
                data_buf = NULL;
            }
            continue;
        }

        /* Classify the read before the output flush touches OpenSSL. */
        const int ssl_error = SSL_get_error(ls->ssl, n);
        if (filled != 0)
            tunnelNextUpstreamPayload(t, l, data_buf);
        else
            bufferpoolReuseBuffer(pool, data_buf);

        if (! tlsserverFlushSslOutput(t, l, ls))
        {
            return false;
        }

        switch (ssl_error)
        {
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            return true;
        case SSL_ERROR_ZERO_RETURN:
            if (ls->verbose)
            {
                LOGD("TlsServer: worker %u received TLS close_notify from peer", (unsigned int) lineGetWID(l));
            }
            tlsserverFinishTlsOutput(t, l, true);
            return true;
        default:
            LOGW("TlsServer: SSL_read failed while decrypting upstream TLS bytes (ssl_error=%d)", ssl_error);
            tlsserverPrintSSLError();
            return false;
        }
    }
}

input_result_t tlsserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->upstream_finished)
    {
        inputDrop(incoming);
        return kInputReady;
    }

    if (ls->fallback_mode)
    {
        tlsserverSendFallbackPayload(t, l, ls);
        return kInputReady;
    }

    sbuf_t *buf = tlsserverTakeWire(t, l, ls, incoming);
    if (buf == NULL)
        return kInputReady;
    if (ls->verbose)
        LOGD("TlsServer: worker %u received %zu upstream TLS bytes", (unsigned int) lineGetWID(l), sbufGetLength(buf));

    /* The library owns its buffer on both acceptance and refusal. */
    if (UNLIKELY(! tlsbufferbioFeed(SSL_get_rbio(ls->ssl), buf)))
    {
        LOGW("TlsServer: TLS input BIO admission failed");
        goto failed;
    }

    while (UNLIKELY(! ls->handshake_completed))
    {
        enum tlsserver_handshake_result_e handshake_result = tlsserverPerformHandshake(t, l, ls);

        if (handshake_result == kTlsServerHandshakeFallback)
        {
            discard tlsserverStartFallback(t, l, ls);
            return kInputReady;
        }

        if (UNLIKELY(handshake_result == kTlsServerHandshakeFatal))
            goto failed;

        if (handshake_result == kTlsServerHandshakeWantMore)
            break;
    }

    if (LIKELY(ls->handshake_completed) && UNLIKELY(! tlsserverReadDecryptedData(t, l, ls)))
        goto failed;
    return kInputReady;

failed:
    tlsserverPrintSSLState(ls->ssl);
    tlsserverCloseLineFatal(t, l);
    return kInputReady;
}
