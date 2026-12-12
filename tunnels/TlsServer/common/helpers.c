#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/err.h>

/* OpenSSL has reassembled the ClientHello, but has not negotiated or emitted TLS yet. */
int tlsserverOnClientHello(SSL *ssl, int *ad, void *arg)
{
    tlsserver_tstate_t  *ts        = arg;
    tlsserver_lstate_t  *ls        = SSL_get_app_data(ssl);
    const unsigned char *extension = NULL;
    size_t               length    = 0;
    bool                 matches   = false;

    /* A second ClientHello after HelloRetryRequest must stay on the TLS branch. */
    if (ls->tls_committed)
    {
        return SSL_CLIENT_HELLO_SUCCESS;
    }

    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &extension, &length))
    {
        /* Match OpenSSL's accepted server_name shape: one nonempty host_name, no NUL. */
        if (length < 5 || (((size_t) extension[0] << 8) | extension[1]) != length - 2 ||
            extension[2] != TLSEXT_NAMETYPE_host_name || (((size_t) extension[3] << 8) | extension[4]) != length - 5 ||
            length == 5 || length - 5 > TLSEXT_MAXLEN_host_name || memchr(extension + 5, 0, length - 5) != NULL)
        {
            *ad = SSL_AD_DECODE_ERROR;
            return SSL_CLIENT_HELLO_ERROR;
        }
        matches = stringLength(ts->expected_sni) == length - 5 &&
                  strnicmp((const char *) extension + 5, ts->expected_sni, length - 5) == 0;
    }

    if (matches)
    {
        return SSL_CLIENT_HELLO_SUCCESS;
    }

    /* Suspend without an alert. The payload driver releases SSL and replays the saved wire bytes. */
    ls->sni_fallback_requested = true;
    return SSL_CLIENT_HELLO_RETRY;
}

int tlsserverOnServername(SSL *ssl, int *ad, void *arg)
{
    tlsserver_tstate_t *ts = arg;
    const char         *sni;

    /* This callback is installed only for a configured SNI. */
    assert(ts->expected_sni != NULL);

    sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);

    if (sni == NULL || stricmp(sni, ts->expected_sni) != 0)
    {
        LOGW("TlsServer: rejected TLS connection due to SNI mismatch, expected_bytes=\"%zu\", got_bytes=\"%zu\"",
             tlsserverLogTextBytes(ts->expected_sni),
             tlsserverLogTextBytes(sni));
        *ad = SSL_AD_UNRECOGNIZED_NAME;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }

    if (ts->verbose)
    {
        LOGD("TlsServer: accepted SNI (sni_bytes=%zu)", tlsserverLogTextBytes(sni));
    }

    return SSL_TLSEXT_ERR_OK;
}

int tlsserverOnAlpnSelect(SSL *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                          unsigned int inlen, void *arg)
{
    discard                   ssl;
    const tlsserver_tstate_t *ts = arg;
    for (unsigned int i = 0; i < ts->alpns_length; ++i)
    {
        unsigned int client_offset = 0;

        while (client_offset < inlen)
        {
            unsigned int current_len = in[client_offset];
            if (current_len == 0 || client_offset + 1U + current_len > inlen)
            {
                LOGW("TlsServer: rejected TLS connection due to malformed ALPN extension");
#ifdef SSL_AD_DECODE_ERROR
                return SSL_TLSEXT_ERR_ALERT_FATAL;
#else
                return SSL_TLSEXT_ERR_NOACK;
#endif
            }

            const unsigned char *cur = &in[client_offset + 1];

            if (ts->alpns[i].name_length == current_len && memoryCompare(cur, ts->alpns[i].name, current_len) == 0)
            {
                *out    = cur;
                *outlen = (unsigned char) current_len;
                if (ts->verbose)
                {
                    LOGD("TlsServer: selected ALPN (alpn_bytes=%u)", current_len);
                }
                return SSL_TLSEXT_ERR_OK;
            }

            client_offset += 1U + current_len;
        }
    }

    if (ts->verbose)
    {
        LOGD("TlsServer: no configured ALPN matched the client offer; continuing without ALPN");
    }
    return SSL_TLSEXT_ERR_NOACK;
}

void tlsserverPrintSSLState(const SSL *ssl)
{
    LOGD("TlsServer: OpenSSL State: %s", SSL_state_string_long(ssl));
}

void tlsserverPrintSSLError(void)
{
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL)
    {
        LOGE("TlsServer: failed to allocate BIO for OpenSSL error printing");
        return;
    }

    ERR_print_errors(bio);

    char  *buf = NULL;
    size_t len = BIO_get_mem_data(bio, &buf);
    if (len > 0)
    {
        LOGE("TlsServer: OpenSSL Error: %.*s", (int) len, buf);
    }
    else
    {
        LOGD("TlsServer: OpenSSL error queue is empty");
    }
    BIO_free(bio);
}

void tlsserverTunnelstateDestroy(tlsserver_tstate_t *ts)
{
    if (ts->threadlocal_ssl_contexts != NULL)
    {
        int worker_count = getWorkersCount();
        for (int i = 0; i < worker_count; ++i)
        {
            if (ts->threadlocal_ssl_contexts[i] != NULL)
            {
                SSL_CTX_free(ts->threadlocal_ssl_contexts[i]);
            }
        }
        memoryFree(ts->threadlocal_ssl_contexts);
        ts->threadlocal_ssl_contexts = NULL;
    }

    for (unsigned int i = 0; i < ts->alpns_length; ++i)
    {
        memoryFree(ts->alpns[i].name);
    }
    memoryFree(ts->alpns);
    ts->alpns        = NULL;
    ts->alpns_length = 0;

    memoryFree(ts->expected_sni);
    memoryFree(ts->cert_file);
    memoryFree(ts->key_file);
    memoryFree(ts->ciphers);
    ts->expected_sni = NULL;
    ts->cert_file    = NULL;
    ts->key_file     = NULL;
    ts->ciphers      = NULL;
}

static void tlsserverHandshakeDeadlineTimerCallback(wtimer_t *timer)
{
    tlsserver_lstate_t *ls = weventGetUserdata(timer);
    assert(ls != NULL && ls->handshake_deadline_timer == timer && ! ls->handshake_completed && ! ls->fallback_mode &&
           ls->ssl != NULL && ls->line != NULL && ls->tunnel != NULL && lineIsAlive(ls->line));

    ls->handshake_deadline_timer = NULL;

    const tlsserver_tstate_t *ts = tunnelGetState(ls->tunnel);
    LOGW("TlsServer: closing connection: TLS handshake deadline expired (handshake_timeout_ms=%u)",
         ts->handshake_timeout_ms);
    tlsserverCloseLineFatal(ls->tunnel, ls->line);
}

void tlsserverDisarmHandshakeDeadline(tlsserver_lstate_t *ls)
{
    if (ls->handshake_deadline_timer == NULL)
    {
        return;
    }

    weventSetUserData(ls->handshake_deadline_timer, NULL);
    wtimerDelete(ls->handshake_deadline_timer);
    ls->handshake_deadline_timer = NULL;
}

bool tlsserverArmHandshakeDeadline(tunnel_t *t, line_t *l, tlsserver_lstate_t *ls)
{
    tlsserver_tstate_t *ts = tunnelGetState(t);

    if (ts->handshake_timeout_ms == 0)
    {
        // no deadline is configured, there is nothing to arm
        return true;
    }

    tlsserverDisarmHandshakeDeadline(ls);

    wtimer_t *timer = wtimerAddDeadline(
        getWorkerLoop(lineGetWID(l)), tlsserverHandshakeDeadlineTimerCallback, ts->handshake_timeout_ms);

    if (timer == NULL)
    {
        // the deadline stays disarmed and no userdata is published; the caller closes this line
        LOGE("TlsServer: failed to create the TLS handshake deadline timer for this line");
        return false;
    }

    ls->handshake_deadline_timer = timer;

    weventSetUserData(timer, ls);

    return true;
}
