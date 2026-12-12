#include "structure.h"

#include "loggers/network_logger.h"

enum tlsserver_probe_classification_e
{
    kTlsServerProbeNeedMore,
    kTlsServerProbePlaintext,
    kTlsServerProbeTlsLike
};

static enum tlsserver_probe_classification_e tlsserverClassifyFallbackProbe(tlsserver_lstate_t *ls, sbuf_t *buf)
{
    if (ls->fallback_probe_tls_like)
    {
        return kTlsServerProbeTlsLike;
    }

    /* The only incomplete prefix retained across calls is a lone 0x16. */
    const uint8_t *data = sbufGetRawPtr(buf);
    assert(sbufGetLength(buf) != 0);
    if (! bufferstreamIsEmpty(&ls->fallback_probe))
    {
        assert(bufferstreamGetLength(&ls->fallback_probe) == 1 &&
               bufferstreamViewByteAt(&ls->fallback_probe, 0) == 0x16);
        return data[0] == 0x03 ? kTlsServerProbeTlsLike : kTlsServerProbePlaintext;
    }
    if (data[0] != 0x16)
        return kTlsServerProbePlaintext;
    if (sbufGetLength(buf) == 1)
        return kTlsServerProbeNeedMore;
    return data[1] == 0x03 ? kTlsServerProbeTlsLike : kTlsServerProbePlaintext;
}

static bool tlsserverReadDecryptedData(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    buffer_pool_t *pool = lineGetBufferPool(l);
    while (true)
    {
        if (ls->upstream_finished)
        {
            return true;
        }

        /* During a wire handoff we still have to process control records,
         * especially close_notify. Leave any later plaintext in OpenSSL for
         * the outer reader so it cannot overtake the current delivery. */
        const bool nested = ls->plaintext_awaiting_delivery;
        sbuf_t    *data_buf =
            nested ? NULL : bufferpoolGetBestFit(pool, SSL3_RT_MAX_PLAIN_LENGTH, bufferpoolGetLargeBufferPadding(pool));
        uint8_t peek;
        int     n = nested ? SSL_peek(ls->ssl, &peek, 1)
                           : SSL_read(ls->ssl, sbufGetMutablePtr(data_buf), (int) sbufGetWritableCapacity(data_buf));

        if (n > 0)
        {
            if (nested)
                return true;
            sbufSetLength(data_buf, n);
            if (ls->verbose)
            {
                LOGD("TlsServer: worker %u decrypted %d TLS application bytes", (unsigned int) lineGetWID(l), n);
            }

            ls->plaintext_awaiting_delivery = true;
            if (! tlsserverFlushSslOutput(t, l, ls))
            {
                bufferpoolReuseBuffer(pool, data_buf);
                return false;
            }
            ls->plaintext_awaiting_delivery = false;
            if (ls->upstream_finished)
            {
                lineReuseBuffer(l, data_buf);
                return true;
            }

            if (! lineCallWithRefWithBuf(l, tunnelNextUpStreamPayload, t, data_buf))
            {
                LOGW("TlsServer: line closed while forwarding decrypted application bytes upstream");
                return false;
            }
            ls = lineGetState(l, t);
            if (ls->tunnel != t || ls->resources_released)
            {
                return false;
            }
            continue;
        }

        /*
         * SSL_get_error must immediately follow its SSL_read. The output
         * flush below touches OpenSSL and may also re-enter this TLS state.
         */
        int ssl_error = SSL_get_error(ls->ssl, n);
        if (data_buf != NULL)
            bufferpoolReuseBuffer(pool, data_buf);

        if (! tlsserverFlushSslOutput(t, l, ls))
        {
            return false;
        }

        /* A successful flush preserves the TLS association. Reentry can still begin closure. */
        if (ls->upstream_finished)
        {
            return true;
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
            /* A TLS alert arrives as Payload, not the frontend's Finish. The
             * branch retired here cannot later finish the frontend for us. */
            ls->upstream_finished = true;
            if (ls->protected_init_sent && ! lineCallWithRef(l, tunnelNextUpStreamFinish, t))
            {
                return true;
            }
            ls = lineGetState(l, t);
            if (ls->tunnel == t && ! ls->resources_released)
            {
                tlsserverFinishTlsOutput(t, l);
            }
            return true;
        default:
            LOGW("TlsServer: SSL_read failed while decrypting upstream TLS bytes (ssl_error=%d)", ssl_error);
            tlsserverPrintSSLError();
            return false;
        }
    }
}

void tlsserverTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);
    tlsserver_lstate_t *ls = lineGetState(l, t);

    if (ls->upstream_finished)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->fallback_mode)
    {
        discard tlsserverSendFallbackPayload(t, l, ls, buf);
        return;
    }

    lineRef(l);

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u received %zu upstream TLS bytes", (unsigned int) lineGetWID(l), sbufGetLength(buf));
    }

    if (! ls->tls_committed && ts->fallback_tunnel != NULL && sbufGetLength(buf) > 0)
    {
        enum tlsserver_probe_classification_e probe_result = tlsserverClassifyFallbackProbe(ls, buf);

        if (probe_result == kTlsServerProbePlaintext)
        {
            /* Include the triggering input before Init can re-enter with later bytes. */
            bufferstreamPush(&ls->fallback_probe, buf);
            discard tlsserverStartFallback(t, l, ls);
            lineUnref(l);
            return;
        }

        if (probe_result == kTlsServerProbeTlsLike)
        {
            ls->fallback_probe_tls_like = true;
            if (ts->expected_sni == NULL)
            {
                bufferstreamEmpty(&ls->fallback_probe);
            }
        }
        if (probe_result == kTlsServerProbeNeedMore || ts->expected_sni != NULL)
        {
            /* Bound the original wire transcript, including record headers and coalesced trailing bytes. */
            if (sbufGetLength(buf) > kTlsServerMaxFallbackPendingBytes - bufferstreamGetLength(&ls->fallback_probe))
            {
                LOGW("TlsServer: closing connection: pre-routing ClientHello retention limit exceeded "
                     "(retained_bytes=%zu, incoming_bytes=%zu, limit_bytes=%u)",
                     bufferstreamGetLength(&ls->fallback_probe),
                     sbufGetLength(buf),
                     (unsigned) kTlsServerMaxFallbackPendingBytes);
                lineReuseBuffer(l, buf);
                tlsserverCloseLineFatal(t, l);
                lineUnref(l);
                return;
            }
            /* Keep wire bytes, not the receive allocation or its lifetime attachment. Small
             * fragments share compact chunks; large fragments get only their actual size. */
            const uint32_t length = sbufGetLength(buf);
            sbuf_t        *probe =
                sbufCreateWithPadding(max(length, 4096U), bufferpoolGetLargeBufferPadding(lineGetBufferPool(l)));
            sbufSetLength(probe, length);
            sbufWrite(probe, sbufGetRawPtr(buf), length);
            bufferstreamPush(&ls->fallback_probe, probe);
        }
    }

    if (UNLIKELY(sbufGetLength(buf) == 0))
    {
        lineReuseBuffer(l, buf);
        lineUnref(l);
        return;
    }

    /* Admission owns the wire bytes before any callback. Fallback replay above
     * retains its independent transcript until routing has committed. */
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
            lineUnref(l);
            return;
        }

        if (UNLIKELY(handshake_result == kTlsServerHandshakeFatal))
            goto failed;

        if (handshake_result == kTlsServerHandshakeWantMore)
            break;
    }

    if (LIKELY(ls->handshake_completed) && UNLIKELY(! tlsserverReadDecryptedData(t, l, ls)))
        goto failed;
    lineUnref(l);
    return;

failed:
    if (lineIsAlive(l))
    {
        ls = lineGetState(l, t);
        if (ls->tunnel == t && ! ls->resources_released)
        {
            tlsserverPrintSSLState(ls->ssl);
            tlsserverCloseLineFatal(t, l);
        }
    }
    lineUnref(l);
}
