#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/err.h>
#include <openssl/x509.h>

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->fnInitU    = &rdpserverTunnelUpStreamInit;
    t->fnFinU     = &rdpserverTunnelUpStreamFinish;
    t->fnPayloadU = &rdpserverTunnelUpStreamPayload;
    t->fnPauseU   = &rdpserverTunnelUpStreamPause;
    t->fnResumeU  = &rdpserverTunnelUpStreamResume;
    t->fnEstD     = &rdpserverTunnelDownStreamEst;
    t->fnFinD     = &rdpserverTunnelDownStreamFinish;
    t->fnPayloadD = &rdpserverTunnelDownStreamPayload;
    t->fnPauseD   = &rdpserverTunnelDownStreamPause;
    t->fnResumeD  = &rdpserverTunnelDownStreamResume;
    t->onDestroy  = &rdpserverTunnelDestroy;
    t->onWorkerQuiesce = rdpserverWorkerQuiesce;
    t->onWorkerStop    = rdpserverWorkerStop;
}

static SSL_CTX *createServerSslContext(const rdpserver_tstate_t *ts)
{
    ssl_ctx_opt_t params = {.crt_file    = ts->cert_file,
                            .key_file    = ts->key_file,
                            .ca_file     = NULL,
                            .ca_path     = NULL,
                            .verify_peer = 0,
                            .endpoint    = kSslServer};

    SSL_CTX *ctx = (SSL_CTX *) sslCtxNew(&params);
    if (ctx == NULL)
    {
        LOGE("RdpServer: failed to create SSL_CTX from the configured certificate/key");
        return NULL;
    }
    if (! SSL_CTX_set_min_proto_version(ctx, ts->profile->tls_min_version) ||
        ! SSL_CTX_set_max_proto_version(ctx, ts->profile->tls_max_version) ||
        SSL_CTX_set_cipher_list(ctx, ts->profile->tls12_ciphers) != 1)
    {
        LOGE("RdpServer: failed to apply the wire profile TLS parameters");
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (ts->profile->tls_groups != NULL && SSL_CTX_set1_groups_list(ctx, ts->profile->tls_groups) != 1)
    {
        LOGE("RdpServer: failed to apply the wire profile key-exchange groups");
        SSL_CTX_free(ctx);
        return NULL;
    }
    /* No resumption of any kind, no renegotiation. */
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_set_num_tickets(ctx, 0) != 1)
    {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* fallback{node, backend-identity}: absent = standalone. null/false/{}/incomplete/unknown keys are errors. */
static bool parseFallback(rdpserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *fallback = cJSON_GetObjectItemCaseSensitive(settings, "fallback");
    if (fallback == NULL)
        return true;
    const char *allowed[] = {"node", "backend-identity"};
    const char *name = NULL, *identity = NULL;
    if (! cJSON_IsObject(fallback) || fallback->child == NULL ||
        ! rdpConfigCheckKeys(fallback, allowed, ARRAY_SIZE(allowed), "RdpServer", "fallback") ||
        ! rdpConfigRequireString(fallback, "node", "RdpServer", &name) ||
        ! rdpConfigRequireString(fallback, "backend-identity", "RdpServer", &identity))
    {
        LOGF("RdpServer: fallback must be an object with exactly node and backend-identity");
        return false;
    }
    if (stringCompare(identity, "same-leaf-as-frontend") != 0)
    {
        LOGF("RdpServer: fallback.backend-identity must be \"same-leaf-as-frontend\"");
        return false;
    }
    node_t *target = nodemanagerGetConfigNodeByName(node->node_manager_config, name);
    if (target == NULL || target == node || (node->hash_next != 0 && target->hash_name == node->hash_next) ||
        ! (target->layer_group & kNodeLayer4))
    {
        LOGF("RdpServer: fallback.node must name an existing stream node distinct from RdpServer and its next");
        return false;
    }
    ts->has_fallback  = true;
    ts->fallback_node = target;
    return true;
}

static SSL_CTX *createBackendClientContext(const rdpserver_tstate_t *ts)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
        return NULL;
    if (! SSL_CTX_set_min_proto_version(ctx, ts->profile->tls_min_version) ||
        ! SSL_CTX_set_max_proto_version(ctx, ts->profile->tls_max_version) ||
        SSL_CTX_set_cipher_list(ctx, ts->profile->tls12_ciphers) != 1)
    {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    /* Trust comes from exact leaf equality with the frontend leaf, not from a CA store. */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

tunnel_t *rdpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(rdpserver_tstate_t), sizeof(rdpserver_lstate_t));
    if (t == NULL)
        return NULL;
    configureTunnelCallbacks(t);

    rdpserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON        *settings = node->node_settings_json;

    const char *allowed[] = {"wire-profile", "tls", "private-auth", "limits", "shaping", "fallback", "verbose"};
    if (! checkJsonIsObjectAndHasChild(settings) ||
        ! rdpConfigCheckKeys(settings, allowed, ARRAY_SIZE(allowed), "RdpServer", "settings"))
    {
        LOGF("RdpServer: settings must be a non-empty object with known keys only");
        goto fail;
    }
    if (! parseFallback(ts, node, settings))
        goto fail;
    if (jsonGetObjectBoolean(settings, "verbose", &ts->verbose) == kJsonValueInvalid)
    {
        LOGF("RdpServer: verbose must be a boolean");
        goto fail;
    }

    const char *profile_name = NULL;
    if (! rdpConfigRequireString(settings, "wire-profile", "RdpServer", &profile_name) ||
        (ts->profile = rdpWireProfileFind(profile_name)) == NULL)
    {
        LOGF("RdpServer: wire-profile is required and must be a known profile");
        goto fail;
    }
    if (! ts->profile->validated)
        LOGW("RdpServer: wire profile \"%s\" has no reference capture (unvalidated)", ts->profile->name);

    const char  *tls_allowed[] = {"certificate-file", "private-key-file"};
    const cJSON *tls           = rdpConfigRequireObject(settings, "tls", "RdpServer");
    const char  *cert = NULL, *key = NULL;
    if (tls == NULL || ! rdpConfigCheckKeys(tls, tls_allowed, 2, "RdpServer", "tls") ||
        ! rdpConfigRequireString(tls, "certificate-file", "RdpServer", &cert) ||
        ! rdpConfigRequireString(tls, "private-key-file", "RdpServer", &key))
        goto fail;
    ts->cert_file = stringDuplicate(cert);
    ts->key_file  = stringDuplicate(key);

    const char  *auth_allowed[] = {"keys-file"};
    const cJSON *auth           = rdpConfigRequireObject(settings, "private-auth", "RdpServer");
    const char  *keys_file      = NULL;
    if (auth == NULL || ! rdpConfigCheckKeys(auth, auth_allowed, 1, "RdpServer", "private-auth") ||
        ! rdpConfigRequireString(auth, "keys-file", "RdpServer", &keys_file))
        goto fail;
    ts->keys_file = stringDuplicate(keys_file);

    if (! rdpConfigParseLimits(settings, "RdpServer", &ts->limits) ||
        ! rdpConfigParseShaping(settings, "RdpServer", &ts->limits, &ts->shaping))
    {
        goto fail;
    }
    if (ts->shaping.handshake_padding_max != 0)
        ts->limits.max_handshake_padding = ts->shaping.handshake_padding_max;
    if (! rdpConfigParseLimits(settings, "RdpServer", &ts->limits) || ! rdpserverLoadKeys(ts, "RdpServer"))
        goto fail;
    rdpOpeningGateInit(&ts->opening_gate, ts->limits.max_opening_sessions, ts->limits.listener_opening_charge);
    getRandomBytes(ts->dummy_psk, sizeof(ts->dummy_psk));

    ts->worker_count = (unsigned) getWorkersCount();
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * ts->worker_count);
    const int workers = getWorkersCount();
    ts->ssl_contexts  = memoryAllocateZero((size_t) workers * sizeof(SSL_CTX *));
    for (int i = 0; i < workers; ++i)
    {
        ts->ssl_contexts[i] = createServerSslContext(ts);
        if (ts->ssl_contexts[i] == NULL)
            goto fail;
    }
    if (ts->has_fallback)
    {
        t->onChain = rdpserverTunnelOnChain;
        ts->client_contexts = memoryAllocateZero((size_t) workers * sizeof(SSL_CTX *));
        for (int i = 0; i < workers; ++i)
        {
            ts->client_contexts[i] = createBackendClientContext(ts);
            if (ts->client_contexts[i] == NULL)
            {
                LOGF("RdpServer: failed to create the backend TLS client context");
                goto fail;
            }
        }
        X509 *leaf = SSL_CTX_get0_certificate(ts->ssl_contexts[0]);
        uint8_t *der = NULL;
        const int der_length = leaf != NULL ? i2d_X509(leaf, &der) : 0;
        if (der_length <= 0)
        {
            LOGF("RdpServer: cannot encode the frontend leaf certificate");
            goto fail;
        }
        ts->leaf_der = memoryAllocate((size_t) der_length);
        memoryCopy(ts->leaf_der, der, (size_t) der_length);
        ts->leaf_der_length = (size_t) der_length;
        OPENSSL_free(der);
    }
    return t;

fail:
    rdpserverTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
