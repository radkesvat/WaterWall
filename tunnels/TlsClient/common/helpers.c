#include "structure.h"

#include "loggers/network_logger.h"

void tlsclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    discard             reason;
    tlsclient_lstate_t *ls = lineGetState(l, t);
    /* Setup refusal can precede publication, including a partial SSL allocation. */
    if (ls->line != NULL)
        tlsclientLinestateDestroy(ls);
}

void tlsclientCloseLineBidirectional(tunnel_t *t, line_t *l)
{
    tunnelCloseFrom(t, l);
}

bool tlsclientFeedCiphertext(tlsclient_lstate_t *ls, sbuf_t *buf)
{
    const size_t incoming = sbufGetLength(buf);
    if (tlsbufferbioFeed(ls->rbio, buf))
        return true;

    LOGW("TlsClient: TLS input BIO limit exceeded (pending_bytes=%zu, incoming_bytes=%zu)",
         BIO_ctrl_pending(ls->rbio),
         incoming);
    return false;
}

void tlsclientLogSSLState(const tlsclient_lstate_t *ls)
{
    if (ls->verbose)
        LOGD("TlsClient: BoringSSL State: %s", SSL_state_string_long(ls->ssl));
}

void tlsclientLogReadFailure(int ssl_error)
{
    const uint32_t error = ERR_peek_error();
    LOGW("TlsClient: TLS record read failed (ssl_error=%d, reason=%s)",
         ssl_error,
         error != 0 ? ERR_reason_error_string(error) : "no BoringSSL error queued");
}

void tlsclientPrintSSLError(void)
{
    BIO *bio = BIO_new(BIO_s_mem());
    ERR_print_errors(bio);
    char  *buf = NULL;
    size_t len = BIO_get_mem_data(bio, &buf);
    if (len > 0)
    {
        LOGE("TlsClient: BoringSSL Error: %.*s", (int) len, buf);
    }
    BIO_free(bio);
}

bool tlsclientConfigureSslForConnect(SSL *ssl, const char *sni, const uint8_t *ech_grease_override_payload,
                                     size_t ech_grease_override_payload_len)
{
    SSL_set_connect_state(ssl);

    if (SSL_set_tlsext_host_name(ssl, sni) != 1)
    {
        return false;
    }

    const int verify_mode = SSL_get_verify_mode(ssl);
    if (verify_mode < 0)
    {
        return false;
    }

    if ((verify_mode & SSL_VERIFY_PEER) != 0)
    {
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (SSL_set1_host(ssl, sni) != 1)
        {
            return false;
        }
    }

    if (ech_grease_override_payload != NULL && ech_grease_override_payload_len > 0)
    {
        if (SSL_set1_ech_grease_override_payload(ssl, ech_grease_override_payload, ech_grease_override_payload_len) !=
            1)
        {
            return false;
        }
    }

    return true;
}

bool tlsclientCreateClientHelloFromContext(SSL_CTX *ssl_ctx, const char *sni,
                                           const uint8_t *ech_grease_override_payload,
                                           size_t ech_grease_override_payload_len, const uint8_t *alpn_wire,
                                           size_t alpn_wire_len, sbuf_t **out)
{
    assert(ssl_ctx != NULL && sni != NULL && out != NULL);

    *out = NULL;

    const size_t sni_len = stringLength(sni);
    if (sni_len == 0 || sni_len > kTlsClientMaxSniLength)
    {
        return false;
    }

    /*
     * The scratch line state and the drained ClientHello both come from the
     * calling worker's pool, so this needs an ordinary event worker. An
     * unregistered thread fails cleanly here instead
     * of borrowing worker 0's pool.
     */
    if (! currentThreadIsWorker())
    {
        return false;
    }
    buffer_pool_t *pool = getCurrentWorkerBufferPool();

    STACK_ALLOCATE_CACHE_ALIGNED(tlsclient_lstate_t, ls);
    memoryZero(ls, sizeof(*ls));
    const tlsrecordshaping_config_t no_record_shaping = {0};
    if (! tlsclientLinestateInitializeWithShaping(
            ls, ssl_ctx, pool, alpn_wire, alpn_wire_len, &no_record_shaping, false))
    {
        // the temporary line state released itself already, *out stays NULL
        return false;
    }

    if (! tlsclientConfigureSslForConnect(ls->ssl, sni, ech_grease_override_payload, ech_grease_override_payload_len))
    {
        tlsclientLinestateDestroy(ls);
        return false;
    }

    int            n      = SSL_connect(ls->ssl);
    enum sslstatus status = getSslStatus(ls->ssl, n);

    if (status == kSslstatusFail)
    {
        tlsclientLinestateDestroy(ls);
        return false;
    }

    const bool drained = tlsclientDrainBioToBuffer(pool, ls->wbio, out);
    tlsclientLinestateDestroy(ls);
    return drained && *out != NULL;
}

bool tlsclientCreateEchGreaseInnerClientHello(tlsclient_tstate_t *ts, wid_t wid, sbuf_t **out)
{
    assert(ts != NULL && out != NULL);

    *out = NULL;

    if (ts->ech_grease_sni_override == NULL)
    {
        return true;
    }

    // Per-event-worker context array: the caller must be the event worker that
    // owns `wid`, and `wid` must index a getWorkersCount()-sized array.
    if (wid >= getWorkersCount() || ! currentThreadOwnsWorker(wid))
    {
        return false;
    }

    if (ts->threadlocal_ech_grease_inner_ssl_contexts == NULL ||
        ts->threadlocal_ech_grease_inner_ssl_contexts[wid] == NULL)
    {
        return false;
    }

    return tlsclientCreateClientHelloFromContext(ts->threadlocal_ech_grease_inner_ssl_contexts[wid],
                                                 ts->ech_grease_sni_override,
                                                 NULL,
                                                 0,
                                                 ts->alpn_wire,
                                                 ts->alpn_wire_len,
                                                 out);
}

static void tlsclientFreeSslContextPool(SSL_CTX ***contexts)
{
    assert(contexts != NULL);
    if (*contexts == NULL)
    {
        return;
    }

    int worker_count = getWorkersCount();
    for (int i = 0; i < worker_count; ++i)
    {
        if ((*contexts)[i] != NULL)
        {
            SSL_CTX_free((*contexts)[i]);
        }
    }

    memoryFree(*contexts);
    *contexts = NULL;
}

void tlsclientTunnelstateDestroy(tlsclient_tstate_t *ts)
{
    assert(ts != NULL);

    if (ts->fragment_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->fragment_tunnel);
        ts->fragment_tunnel = NULL;
    }
    cJSON_Delete(ts->fragment_settings);
    ts->fragment_settings = NULL;
    nodeClearChild(&ts->fragment_node);

    tlsclientFreeSslContextPool(&ts->threadlocal_ssl_contexts);
    tlsclientFreeSslContextPool(&ts->threadlocal_ech_grease_inner_ssl_contexts);

    memoryFree(ts->alpn_wire);
    memoryFree(ts->sni);
    memoryFree(ts->ech_grease_sni_override);

    ts->alpn_wire                                 = NULL;
    ts->alpn_wire_len                             = 0;
    ts->sni                                       = NULL;
    ts->ech_grease_sni_override                   = NULL;
    ts->verify                                    = false;
    ts->verbose                                   = false;
    ts->x25519mlkem768_enabled                    = false;
    ts->threadlocal_ech_grease_inner_ssl_contexts = NULL;
}
