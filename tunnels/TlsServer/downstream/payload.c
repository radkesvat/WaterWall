#include "structure.h"

#include "loggers/network_logger.h"

input_result_t tlsserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    assert(! ls->upstream_finished);
    if (ls->fallback_mode)
    {
        inputForward(incoming);
        return kInputReady;
    }

    sbuf_t *buf = inputTake(incoming);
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
    /* The current batch is already handed off. An admission stall can still
     * prevent the transport from accepting the next plaintext input. */
    if (tunnelWriteDownstream(t, l) == kTunnelFlowWaiting)
        tunnelHoldDownstreamInput(t, l);
    lineReuseBuffer(l, buf);
    return kInputReady;

failed:
    lineReuseBuffer(l, buf);
    tlsserverPrintSSLState(ls->ssl);
    tlsserverCloseLineFatal(t, l);
    return kInputReady;
}
