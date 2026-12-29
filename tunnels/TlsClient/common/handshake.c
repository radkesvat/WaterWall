#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

static void logHandshakeComplete(line_t *l, tlsclient_lstate_t *ls)
{
    const uint8_t *alpn     = NULL;
    unsigned int   alpn_len = 0;

    SSL_get0_alpn_selected(ls->ssl, &alpn, &alpn_len);

    if (alpn_len > 0)
    {
        LOGD("TlsClient: worker %u TLS handshake complete (version=%s, cipher=%s, alpn_bytes=%u)",
             (unsigned int) lineGetWID(l),
             SSL_get_version(ls->ssl),
             SSL_get_cipher_name(ls->ssl),
             alpn_len);
        return;
    }

    LOGD("TlsClient: worker %u TLS handshake complete (version=%s, cipher=%s, alpn=<none>)",
         (unsigned int) lineGetWID(l),
         SSL_get_version(ls->ssl),
         SSL_get_cipher_name(ls->ssl));
}

static void logHandshakeFailure(SSL *ssl)
{
    const long result = SSL_get_verify_result(ssl);
    if (result != X509_V_OK)
    {
        const char *reason = X509_verify_cert_error_string(result);
        LOGE("TlsClient: certificate verification failed (verify_result=%ld, reason=%s)",
             result,
             reason != NULL ? reason : "unknown");
    }
    tlsclientPrintSSLError();
}

static tlsclient_handshake_result_t completeHandshake(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    tlsclient_tstate_t *ts = tunnelGetState(t);
    if (ts->handshake_takeover_enabled && ! tlsclientSslReadBoundaryIsClean(ls))
    {
        LOGW("TlsClient: completing takeover record was not fully consumed");
        return kTlsClientHandshakeFailed;
    }

    if (ls->verbose)
        logHandshakeComplete(l, ls);
    ls->handshake_completed = true;
    tunnelRequireControlInput(t, l, false, false);
    if (! ts->handshake_takeover_enabled)
    {
        /* Finished reverses direction. Keep the existing startup hold
         * until the wire accepts it, including through a capacity stall. */
        if (tunnelWriteUpstream(t, l) == kTunnelFlowProceed)
            tunnelReleaseUpstreamInput(t, l);
        return kTlsClientHandshakeComplete;
    }

    /* The owner can release TLS or take the unread tail. It cannot
     * request its own retirement while this TLS handler is active. */
    if (! ls->handshake_ready_sent)
    {
        if (! lineCanStartWork(l, ts->handshake_owner))
            return kTlsClientHandshakeClosed;
        ls->handshake_ready_sent = true;
        ts->handshake_ready(ts->handshake_owner, l);
        if (ls->takeover_phase == kTlsClientTakeoverRejected)
            return kTlsClientHandshakeFailed;
    }

    if (ls->takeover_phase != kTlsClientTakeoverDrain && ls->takeover_phase != kTlsClientTakeoverPassthrough)
    {
        LOGW("TlsClient: takeover owner did not begin or complete the negotiated handoff");
        return kTlsClientHandshakeFailed;
    }
    return kTlsClientHandshakeComplete;
}

static tlsclient_handshake_result_t advanceHandshake(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls)
{
    while (true)
    {
        const int n     = SSL_connect(ls->ssl);
        const int error = SSL_get_error(ls->ssl, n);
        if (error != SSL_ERROR_NONE && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        {
            logHandshakeFailure(ls->ssl);
            return kTlsClientHandshakeFailed;
        }

        /* Even WANT_READ can produce a flight. Submit it before readiness. */
        if (! tlsclientFlushSslOutput(t, l, ls, false))
        {
            return kTlsClientHandshakeFailed;
        }
        if (SSL_is_init_finished(ls->ssl))
            return completeHandshake(t, l, ls);

        if (error == SSL_ERROR_WANT_READ)
            return kTlsClientHandshakeNeedInput;
        if (error != SSL_ERROR_WANT_WRITE)
        {
            LOGW("TlsClient: SSL_connect returned success before the handshake completed");
            return kTlsClientHandshakeFailed;
        }
    }
}

tlsclient_handshake_result_t tlsclientConsumeHandshake(tunnel_t *t, line_t *l, tlsclient_lstate_t *ls, input_t *input)
{
    const tlsclient_tstate_t *ts = tunnelGetState(t);
    if (! ts->handshake_takeover_enabled)
    {
        if (! tlsclientFeedCiphertext(ls, inputTake(input)))
            return kTlsClientHandshakeFailed;
        return advanceHandshake(t, l, ls);
    }

    /* Give BoringSSL one complete record at a time so that any coalesced
     * post-handshake bytes stay in the stream until the owner takes them. */
    stream_input_t *stream = inputStream(input);
    streamDiscardEmpty(stream);
    while (true)
    {
        sbuf_t *record  = NULL;
        bool    invalid = false;
        if (! tlsclientTakeoverTryReadRecord(stream, &record, &invalid))
        {
            if (! invalid)
                return kTlsClientHandshakeNeedInput;
            LOGW("TlsClient: invalid TLS record header during handshake takeover");
            return kTlsClientHandshakeFailed;
        }
        if (! tlsclientFeedCiphertext(ls, record))
            return kTlsClientHandshakeFailed;

        const tlsclient_handshake_result_t result = advanceHandshake(t, l, ls);
        if (result != kTlsClientHandshakeNeedInput)
            return result;
        if (! tlsclientSslReadBoundaryIsClean(ls))
        {
            LOGW("TlsClient: takeover handshake record left unread ciphertext in BoringSSL");
            return kTlsClientHandshakeFailed;
        }
    }
}
