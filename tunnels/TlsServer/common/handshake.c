#include "structure.h"

#include "loggers/network_logger.h"

static void tlsserverLogHandshakeComplete(line_t *l, tlsserver_lstate_t *ls)
{
    const SSL           *ssl    = ls->ssl;
    const char          *sni    = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    const unsigned char *alpn   = NULL;
    unsigned int         alpn_l = 0;

    SSL_get0_alpn_selected(ssl, &alpn, &alpn_l);

    if (alpn_l > 0)
    {
        LOGD("TlsServer: worker %u TLS handshake complete (version=%s, cipher=%s, sni_bytes=%zu, alpn_bytes=%u)",
             (unsigned int) lineGetWID(l),
             SSL_get_version(ssl),
             SSL_get_cipher_name(ssl),
             tlsserverLogTextBytes(sni),
             alpn_l);
        return;
    }

    LOGD("TlsServer: worker %u TLS handshake complete (version=%s, cipher=%s, sni_bytes=\"%zu\", alpn=<none>)",
         (unsigned int) lineGetWID(l),
         SSL_get_version(ssl),
         SSL_get_cipher_name(ssl),
         tlsserverLogTextBytes(sni));
}

static bool tlsserverPendingOutputStartsServerHello(tlsserver_lstate_t *ls)
{
    BIO *wbio = SSL_get_wbio(ls->ssl);
    assert(wbio != NULL);

    uint8_t record[6];
    if (tlsbufferbioPeek(wbio, record, sizeof(record)) != sizeof(record))
    {
        return false;
    }

    return record[0] == 0x16 && record[1] == 0x03 && record[2] <= 0x04 && record[5] == 0x02;
}

enum tlsserver_handshake_result_e tlsserverPerformHandshake(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts     = tunnelGetState(t);
    int                 n      = SSL_accept(ls->ssl);
    const int           sslerr = SSL_get_error(ls->ssl, n);
    const bool failed = sslerr != SSL_ERROR_NONE && sslerr != SSL_ERROR_WANT_READ && sslerr != SSL_ERROR_WANT_WRITE;

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u SSL_accept returned %d (ssl_error=%d, state=\"%s\")",
             (unsigned int) lineGetWID(l),
             n,
             sslerr,
             SSL_state_string_long(ls->ssl));
    }

    if (ls->sni_fallback_requested)
    {
        return kTlsServerHandshakeFallback;
    }

    if (! ls->tls_committed && tlsserverPendingOutputStartsServerHello(ls))
    {
        ls->tls_committed = true;
        /* HelloRetryRequest also commits the route. It does not admit a service. */
        bufferstreamEmpty(&ls->fallback_probe);
    }

    if (failed && ! ls->tls_committed && ts->fallback_tunnel != NULL)
    {
        if (! ls->fallback_probe_tls_like && bufferstreamIsEmpty(&ls->fallback_probe))
        {
            if (ls->verbose)
            {
                LOGD("TlsServer: OpenSSL rejected non-TLS bytes before ServerHello; switching to fallback");
            }
            return kTlsServerHandshakeFallback;
        }

        LOGW("TlsServer: OpenSSL rejected TLS-looking bytes before ServerHello; closing connection");
        discard tlsserverFlushSslOutput(t, l, ls, false);
        return kTlsServerHandshakeFatal;
    }

    /* A reversed flight can exhaust the line queue. Abort bars opening
     * the service even while this handshake frame still owns its state. */
    if (! tlsserverFlushSslOutput(t, l, ls, false) || ! lineCanStartWork(l, t))
    {
        LOGW("TlsServer: TLS handshake failed while flushing handshake output");
        return kTlsServerHandshakeFatal;
    }

    if (! failed && SSL_is_init_finished(ls->ssl))
    {
        ls->handshake_completed = true;
        tlsserverDisarmHandshakeDeadline(ls);
        tlsserverLogHandshakeComplete(l, ls);

        /* The final flight precedes backend output and plaintext in this same read. */
        tlsserverStartProtectedBranch(t, l, ls);
    }

    if (failed)
    {
        LOGW("TlsServer: SSL_accept failed (ssl_error=%d, state=\"%s\")", sslerr, SSL_state_string_long(ls->ssl));
        tlsserverPrintSSLError();
        return kTlsServerHandshakeFatal;
    }

    if (! ls->handshake_completed && sslerr == SSL_ERROR_WANT_READ)
    {
        if (ls->verbose)
        {
            LOGD("TlsServer: worker %u TLS handshake wants more upstream bytes", (unsigned int) lineGetWID(l));
        }
        return kTlsServerHandshakeWantMore;
    }

    return kTlsServerHandshakeProgress;
}
