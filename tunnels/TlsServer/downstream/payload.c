#include "structure.h"

#include "loggers/network_logger.h"

static void tlsserverWireReady(void *userdata)
{
    tlsserver_lstate_t *ls = userdata;
    tlsserverResumeBackend(ls->tunnel, ls->line, ls);
}

void tlsserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    assert(! ls->upstream_finished);
    if (ls->fallback_mode)
    {
        tunnelPrevDownstreamPayload(t, l, buf);
        return;
    }

    assert(ls->handshake_completed);
    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u received %zu downstream cleartext bytes",
             (unsigned int) lineGetWID(l),
             sbufGetLength(buf));
    }

    /* OpenSSL can fill the write BIO with the entire call. Coalesce only
     * small batches and check a live shaper at each record boundary. */
    while (sbufGetLength(buf) != 0)
    {
        const size_t limit = ls->shaping_output.initialized ? SSL3_RT_MAX_PLAIN_LENGTH : 4U * SSL3_RT_MAX_PLAIN_LENGTH;
        const int    count = (int) min(sbufGetLength(buf), limit);
        ls->shaping_writing_application = true;
        const int written               = SSL_write(ls->ssl, sbufGetRawPtr(buf), count);
        ls->shaping_writing_application = false;
        if (UNLIKELY(written <= 0))
        {
            LOGW("TlsServer: SSL_write failed (ssl_error=%d)", SSL_get_error(ls->ssl, written));
            tlsserverPrintSSLError();
            goto failed;
        }
        if (UNLIKELY(! tlsserverFlushSslOutput(t, l, ls, false)))
            goto failed;
        sbufShiftRight(buf, (size_t) written);
    }
    /* A transport can block without Pause. Gate the next plaintext input
     * until it has accepted the current ciphertext and can receive again. */
    if ((tunnelNeighborPayloadBlocked(t, l, false) || tunnelPressurePending(t, l, false)) && tunnelCanSend(t, l, false))
    {
        if (! tunnelDecide(t, l, false, kTunnelDecisionWritable, false, &ls->direct_ready, tlsserverWireReady, ls))
        {
            lineReuseBuffer(l, buf);
            tunnelFailLine(t, l);
            return;
        }
        tlsserverPauseBackend(t, l);
    }
    lineReuseBuffer(l, buf);
    return;

failed:
    lineReuseBuffer(l, buf);
    tlsserverPrintSSLState(ls->ssl);
    tlsserverCloseLineFatal(t, l);
}
