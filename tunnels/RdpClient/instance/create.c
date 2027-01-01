#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/x509.h>

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->fnInitU    = &rdpclientTunnelUpStreamInit;
    t->fnFinU     = &rdpclientTunnelUpStreamFinish;
    t->fnPayloadU = &rdpclientTunnelUpStreamPayload;
    t->fnPauseU   = &rdpclientTunnelUpStreamPause;
    t->fnResumeU  = &rdpclientTunnelUpStreamResume;
    t->fnEstD     = &rdpclientTunnelDownStreamEst;
    t->fnFinD     = &rdpclientTunnelDownStreamFinish;
    t->fnPayloadD = &rdpclientTunnelDownStreamPayload;
    t->fnPauseD   = &rdpclientTunnelDownStreamPause;
    t->fnResumeD  = &rdpclientTunnelDownStreamResume;
    t->onDestroy  = &rdpclientTunnelDestroy;
    t->onWorkerQuiesce = rdpclientWorkerQuiesce;
    t->onWorkerStop    = rdpclientWorkerStop;
}

static SSL_CTX *createClientSslContext(const rdpclient_tstate_t *ts)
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
    /* No resumption: no session cache and no stored tickets. Whether the empty session_ticket
     * extension is advertised is a profile property (rdpclientApplyContextHello), the way FreeRDP does it. */
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (! rdpclientApplyContextHello(ctx, ts->profile))
    {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (ts->pin_mode)
    {
        /* The pinned leaf is checked after the handshake; no CA trust is involved. */
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    else
    {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (X509_STORE_load_locations(SSL_CTX_get_cert_store(ctx), ts->ca_file, NULL) != 1)
        {
            LOGE("RdpClient: failed to load server.ca-file");
            SSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}

tunnel_t *rdpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(rdpclient_tstate_t), sizeof(rdpclient_lstate_t));
    if (t == NULL)
        return NULL;
    configureTunnelCallbacks(t);

    rdpclient_tstate_t *ts       = tunnelGetState(t);
    const cJSON        *settings = node->node_settings_json;

    const char *allowed[] = {"wire-profile", "server", "private-auth", "limits", "shaping", "verbose"};
    if (! checkJsonIsObjectAndHasChild(settings) ||
        ! rdpConfigCheckKeys(settings, allowed, ARRAY_SIZE(allowed), "RdpClient", "settings"))
    {
        LOGF("RdpClient: settings must be a non-empty object with known keys only");
        goto fail;
    }
    if (jsonGetObjectBoolean(settings, "verbose", &ts->verbose) == kJsonValueInvalid)
    {
        LOGF("RdpClient: verbose must be a boolean");
        goto fail;
    }

    const char *profile_name = NULL;
    if (! rdpConfigRequireString(settings, "wire-profile", "RdpClient", &profile_name) ||
        (ts->profile = rdpWireProfileFind(profile_name)) == NULL)
    {
        LOGF("RdpClient: wire-profile is required and must be a known profile");
        goto fail;
    }
    if (! ts->profile->validated)
        LOGW("RdpClient: wire profile \"%s\" has no reference capture (unvalidated)", ts->profile->name);

    const char  *server_allowed[] = {"pin-sha256", "hostname", "ca-file", "sni"};
    const cJSON *server           = rdpConfigRequireObject(settings, "server", "RdpClient");
    if (server == NULL || ! rdpConfigCheckKeys(server, server_allowed, ARRAY_SIZE(server_allowed), "RdpClient", "server"))
        goto fail;
    const char *pin = NULL, *hostname = NULL, *ca = NULL, *sni = NULL;
    if (jsonGetObjectNonEmptyString(server, "pin-sha256", &pin) == kJsonValueInvalid ||
        jsonGetObjectNonEmptyString(server, "hostname", &hostname) == kJsonValueInvalid ||
        jsonGetObjectNonEmptyString(server, "ca-file", &ca) == kJsonValueInvalid ||
        jsonGetObjectNonEmptyString(server, "sni", &sni) == kJsonValueInvalid)
    {
        LOGF("RdpClient: server members must be non-empty strings");
        goto fail;
    }
    if ((pin != NULL) == (hostname != NULL))
    {
        LOGF("RdpClient: server requires exactly one of pin-sha256 or hostname");
        goto fail;
    }
    if (pin != NULL)
    {
        ts->pin_mode = true;
        if (ca != NULL || ! rdpConfigParseHex32(pin, ts->pin))
        {
            LOGF("RdpClient: pin-sha256 must be 64 hex characters and cannot be combined with ca-file");
            goto fail;
        }
    }
    else
    {
        if (ca == NULL)
        {
            LOGF("RdpClient: hostname mode requires server.ca-file");
            goto fail;
        }
        ts->hostname = stringDuplicate(hostname);
        ts->ca_file  = stringDuplicate(ca);
    }
    if (sni != NULL)
        ts->sni = stringDuplicate(sni);

    const char  *auth_allowed[] = {"key-id", "key-file"};
    const cJSON *auth           = rdpConfigRequireObject(settings, "private-auth", "RdpClient");
    int64_t      key_id         = 0;
    const char  *key_file       = NULL;
    if (auth == NULL || ! rdpConfigCheckKeys(auth, auth_allowed, 2, "RdpClient", "private-auth") ||
        jsonGetObjectIntegerInRange(auth, "key-id", 0, UINT32_MAX, &key_id) != kJsonValuePresent ||
        ! rdpConfigRequireString(auth, "key-file", "RdpClient", &key_file) ||
        ! rdpConfigLoadKeyFile(key_file, ts->psk))
    {
        LOGF("RdpClient: private-auth needs key-id and a key-file holding 64 hex characters");
        goto fail;
    }
    ts->key_id = (uint32_t) key_id;

    if (! rdpConfigParseLimits(settings, "RdpClient", &ts->limits) ||
        ! rdpConfigParseShaping(settings, "RdpClient", &ts->limits, &ts->shaping))
    {
        goto fail;
    }
    if (ts->shaping.handshake_padding_max != 0)
        ts->limits.max_handshake_padding = ts->shaping.handshake_padding_max;
    if (! rdpConfigParseLimits(settings, "RdpClient", &ts->limits))
        goto fail;

    ts->worker_count = (unsigned) getWorkersCount();
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers) * ts->worker_count);
    const int workers = getWorkersCount();
    ts->ssl_contexts  = memoryAllocateZero((size_t) workers * sizeof(SSL_CTX *));
    for (int i = 0; i < workers; ++i)
    {
        ts->ssl_contexts[i] = createClientSslContext(ts);
        if (ts->ssl_contexts[i] == NULL)
            goto fail;
    }
    return t;

fail:
    rdpclientTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}

void rdpclientTunnelstateDestroy(rdpclient_tstate_t *ts)
{
    if (ts->ssl_contexts != NULL)
    {
        const int workers = getWorkersCount();
        for (int i = 0; i < workers; ++i)
        {
            if (ts->ssl_contexts[i] != NULL)
                SSL_CTX_free(ts->ssl_contexts[i]);
        }
        memoryFree(ts->ssl_contexts);
        ts->ssl_contexts = NULL;
    }
    if (ts->workers != NULL)
    {
        for (unsigned i = 0; i < ts->worker_count; ++i)
            assert(ts->workers[i].carriers == NULL);
        memoryFree(ts->workers);
        ts->workers = NULL;
    }
    wCryptoZero(ts->psk, sizeof(ts->psk));
    memoryFree(ts->hostname);
    memoryFree(ts->sni);
    memoryFree(ts->ca_file);
    ts->hostname = ts->sni = ts->ca_file = NULL;
}
