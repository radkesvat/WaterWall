#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/err.h>

enum
{
    kTlsServerDefaultSessionCacheSize                 = 20480,
    kTlsServerDefaultSessionTimeout                   = 300,
    kTlsServerDefaultHandshakeTimeoutMs               = 60000,
    kTlsServerDefaultFallbackIntentionalDelayMs       = 7,
    kTlsServerDefaultFallbackIntentionalDelayJitterMs = 1
};

static const char kTlsServerDefaultAlpn[] = "http/1.1";

static const char *tlsserverSessionCacheName(int mode)
{
    switch (mode)
    {
    case kTlsServerSessionCacheOff:
        return "off";
    case kTlsServerSessionCacheBuiltin:
        return "builtin";
    case kTlsServerSessionCacheNone:
    default:
        return "none";
    }
}

static void tlsserverInfoCallback(const SSL *ssl, int where, int ret)
{
    tlsserver_tstate_t *ts      = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    bool                verbose = ts != NULL && ts->verbose;

    if ((where & SSL_CB_ALERT) != 0)
    {
        const char *alert_type = SSL_alert_type_string_long(ret);
        if (verbose)
        {
            LOGD("TlsServer: TLS alert %s: %s:%s",
                 (where & SSL_CB_READ) != 0 ? "read" : "write",
                 alert_type,
                 SSL_alert_desc_string_long(ret));
        }
        else if (stricmp(alert_type, "fatal") == 0)
        {
            LOGW("TlsServer: TLS fatal alert %s: %s",
                 (where & SSL_CB_READ) != 0 ? "read" : "write",
                 SSL_alert_desc_string_long(ret));
        }
        return;
    }

    if (verbose && (where & SSL_CB_HANDSHAKE_START) != 0)
    {
        LOGD("TlsServer: OpenSSL handshake started (state=\"%s\")", SSL_state_string_long(ssl));
        return;
    }

    if (verbose && (where & SSL_CB_HANDSHAKE_DONE) != 0)
    {
        LOGD("TlsServer: OpenSSL handshake done (state=\"%s\")", SSL_state_string_long(ssl));
    }
}

static void configureTunnelCallbacks(tunnel_t *t)
{
    t->onLineCleanup = tlsserverCleanup;
    t->fnInitU    = &tlsserverTunnelUpstreamInit;
    t->fnFinishU  = &tlsserverTunnelUpstreamFinish;
    t->fnPayloadU = &tlsserverTunnelUpstreamPayload;
    t->fnPauseD   = tlsserverTunnelDownstreamPause;
    t->fnResumeD  = tlsserverTunnelDownstreamResume;
    t->fnPauseU   = &tlsserverTunnelUpstreamPause;
    t->fnResumeU  = &tlsserverTunnelUpstreamResume;
    t->fnEstD     = &tlsserverTunnelDownstreamEst;
    t->fnFinishD  = &tlsserverTunnelDownstreamFinish;
    t->fnPayloadD = &tlsserverTunnelDownstreamPayload;

    t->onDestroy = &tlsserverTunnelDestroy;
}

static bool parseFallbackNode(tlsserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const cJSON *fallback = getJsonObjectItemByKeys(settings, "fallback-node-name", "fallback-node", "fallback");
    if (fallback == NULL)
        return true;

    if (! jsonObjectFieldStringsAreExact(settings, fallback->string) || ! cJSON_IsString(fallback) ||
        fallback->valuestring == NULL || fallback->valuestring[0] == '\0')
    {
        LOGF("TlsServer: fallback-node-name must be a non-empty string");
        return false;
    }

    node_t *target = nodemanagerGetConfigNodeByName(node->node_manager_config, fallback->valuestring);
    if (target == NULL)
    {
        LOGF("TlsServer: fallback node \"%s\" was not found", fallback->valuestring);
        return false;
    }
    if (target == node)
    {
        LOGF("TlsServer: fallback node must not point back to TlsServer itself");
        return false;
    }

    ts->fallback_node = target;
    return true;
}

/* Borrow text during parsing. Only strings needed after construction are copied. */
static bool readStringSetting(const cJSON *settings, const char *key, bool required, const char **value)
{
    json_value_status_t status = jsonGetObjectNonEmptyString(settings, key, value);
    if (status == kJsonValueInvalid || (required && status == kJsonValueMissing) ||
        ! jsonObjectFieldStringsAreExact(settings, key))
    {
        LOGF("TlsServer: %s must be a non-empty string", key);
        return false;
    }
    return true;
}

static bool readBoolSetting(const cJSON *settings, const char *key, bool default_value, bool *out)
{
    *out = default_value;
    if (jsonGetObjectBoolean(settings, key, out) == kJsonValueInvalid)
    {
        LOGF("TlsServer: %s must be a boolean", key);
        return false;
    }
    return true;
}

static bool readCountSetting(const cJSON *settings, const char *key, int default_value, int *out)
{
    int64_t value = default_value;
    if (jsonGetObjectIntegerInRange(settings, key, 0, INT_MAX, &value) == kJsonValueInvalid)
    {
        LOGF("TlsServer: %s must be an integer between 0 and %d", key, INT_MAX);
        return false;
    }
    *out = (int) value;
    return true;
}

static bool parseTlsVersionString(const char *version, int *out)
{
    if (stricmp(version, "TLSv1") == 0 || stricmp(version, "1.0") == 0 || stricmp(version, "TLS1.0") == 0)
    {
        *out = TLS1_VERSION;
        return true;
    }

#ifdef TLS1_1_VERSION
    if (stricmp(version, "TLSv1.1") == 0 || stricmp(version, "1.1") == 0 || stricmp(version, "TLS1.1") == 0)
    {
        *out = TLS1_1_VERSION;
        return true;
    }
#endif

    if (stricmp(version, "TLSv1.2") == 0 || stricmp(version, "1.2") == 0 || stricmp(version, "TLS1.2") == 0)
    {
        *out = TLS1_2_VERSION;
        return true;
    }

#ifdef TLS1_3_VERSION
    if (stricmp(version, "TLSv1.3") == 0 || stricmp(version, "1.3") == 0 || stricmp(version, "TLS1.3") == 0)
    {
        *out = TLS1_3_VERSION;
        return true;
    }
#endif

    return false;
}

static bool parseTlsVersionSetting(const cJSON *settings, const char *key, int default_version, int *out)
{
    const char *value = NULL;
    if (! readStringSetting(settings, key, false, &value))
        return false;

    *out = default_version;
    if (value != NULL && ! parseTlsVersionString(value, out))
    {
        LOGF("TlsServer: unsupported TLS version for %s", key);
        return false;
    }
    return true;
}

static bool parseSessionCacheSetting(tlsserver_tstate_t *ts, const cJSON *settings)
{
    const char *value = "none";
    int         size  = kTlsServerDefaultSessionCacheSize;
    if (! readStringSetting(settings, "session-cache", false, &value))
        return false;

    if (stricmp(value, "none") == 0)
        ts->session_cache_mode = kTlsServerSessionCacheNone;
    else if (stricmp(value, "off") == 0)
        ts->session_cache_mode = kTlsServerSessionCacheOff;
    else if (stricmp(value, "builtin") == 0)
        ts->session_cache_mode = kTlsServerSessionCacheBuiltin;
    else if (strnicmp(value, "builtin:", 8) == 0)
    {
        const char *digits = value + 8;
        uint64_t    parsed;
        if (strspn(digits, "0123456789") != stringLength(digits) || ! jsonParseUint64String(digits, &parsed) ||
            parsed > INT_MAX)
        {
            LOGF("TlsServer: session-cache builtin size must be an integer between 0 and %d", INT_MAX);
            return false;
        }
        size                   = (int) parsed;
        ts->session_cache_mode = kTlsServerSessionCacheBuiltin;
    }
    else
    {
        LOGF("TlsServer: session-cache must be none, off, builtin or builtin:SIZE");
        return false;
    }

    /* A separate size setting takes precedence over the inline size. */
    return readCountSetting(settings, "session-cache-size", size, &ts->session_cache_size);
}

static void tlsserverInitializeSessionIdContext(tlsserver_tstate_t *ts, node_t *node)
{
    struct
    {
        hash_t node_name;
        hash_t node_type;
        hash_t cert_file;
        hash_t key_file;
    } sid_ctx = {.node_name = calcHashBytes(node->name, stringLength(node->name)),
                 .node_type = calcHashBytes(node->type, stringLength(node->type)),
                 .cert_file = calcHashBytes(ts->cert_file, stringLength(ts->cert_file)),
                 .key_file  = calcHashBytes(ts->key_file, stringLength(ts->key_file))};

    memoryCopy(ts->session_id_context, &sid_ctx, sizeof(sid_ctx));
    ts->session_id_context_len = (unsigned int) sizeof(sid_ctx);
}

static bool parseAlpns(tlsserver_tstate_t *ts, const cJSON *settings)
{
    const cJSON *preferred = cJSON_GetObjectItemCaseSensitive(settings, "select-alpns");
    const cJSON *alias     = cJSON_GetObjectItemCaseSensitive(settings, "alpns");
    if (preferred == NULL && alias == NULL)
    {
        ts->alpns                = memoryAllocate(sizeof(*ts->alpns));
        ts->alpns[0].name        = stringDuplicate(kTlsServerDefaultAlpn);
        ts->alpns[0].name_length = sizeof(kTlsServerDefaultAlpn) - 1;
        ts->alpns_length         = 1;
        return true;
    }

    if ((preferred != NULL && ! cJSON_IsArray(preferred)) || (alias != NULL && ! cJSON_IsArray(alias)))
    {
        LOGF("TlsServer: select-alpns and alpns must be arrays");
        return false;
    }
    if (preferred != NULL && preferred->child != NULL && alias != NULL && alias->child != NULL)
    {
        LOGF("TlsServer: alpns and select-alpns cannot both be nonempty");
        return false;
    }

    /* Either spelling can supply the list. An explicit empty list disables selection. */
    const cJSON *list = alias != NULL && alias->child != NULL ? alias : preferred;
    if (list == NULL || list->child == NULL)
        return true;

    const int count = cJSON_GetArraySize(list);
    if (count < 1 || (size_t) count > SIZE_MAX / sizeof(*ts->alpns))
    {
        LOGF("TlsServer: too many ALPN protocols");
        return false;
    }

    ts->alpns         = memoryAllocate((size_t) count * sizeof(*ts->alpns));
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, list)
    {
        const char *name = NULL;
        if (cJSON_IsString(item) && (item->type & cJSON_StringHasEmbeddedNul) == 0 && item->valuestring != NULL &&
            configLexicalCheckEncodingQuiet(item->valuestring, stringLength(item->valuestring)))
            name = item->valuestring;
        else if (cJSON_IsObject(item) && ! readStringSetting(item, "value", true, &name))
            return false;

        const size_t length = name != NULL ? stringLength(name) : 0;
        if (length == 0 || length > UINT8_MAX)
        {
            LOGF("TlsServer: %s[%u] must contain a protocol name of 1 to 255 bytes", list->string, ts->alpns_length);
            return false;
        }
        ts->alpns[ts->alpns_length].name        = stringDuplicate(name);
        ts->alpns[ts->alpns_length].name_length = (unsigned int) length;
        ++ts->alpns_length;
    }
    return true;
}

static bool parseSettings(tlsserver_tstate_t *ts, node_t *node, const cJSON *settings)
{
    const char *cert_file = NULL;
    const char *key_file  = NULL;
    const char *sni       = NULL;
    const char *ciphers   = "HIGH:!aNULL:!MD5";
    if (! readStringSetting(settings, "cert-file", true, &cert_file) ||
        ! readStringSetting(settings, "key-file", true, &key_file) ||
        ! readStringSetting(settings, "sni", false, &sni) || ! readStringSetting(settings, "ciphers", false, &ciphers))
        return false;

    if (sni != NULL && stringLength(sni) > TLSEXT_MAXLEN_host_name)
    {
        LOGF("TlsServer: sni cannot exceed %u bytes", (unsigned int) TLSEXT_MAXLEN_host_name);
        return false;
    }
    ts->cert_file    = stringDuplicate(cert_file);
    ts->key_file     = stringDuplicate(key_file);
    ts->expected_sni = sni != NULL ? stringDuplicate(sni) : NULL;
    ts->ciphers      = stringDuplicate(ciphers);

    if (! readBoolSetting(settings, "verbose", false, &ts->verbose) ||
        ! readBoolSetting(settings, "prefer-server-ciphers", false, &ts->prefer_server_ciphers) ||
        ! readBoolSetting(settings, "session-tickets", true, &ts->session_tickets) ||
        ! readCountSetting(settings, "session-timeout", kTlsServerDefaultSessionTimeout, &ts->session_timeout) ||
        ! parseSessionCacheSetting(ts, settings) ||
        ! parseTlsVersionSetting(settings, "min-version", TLS1_2_VERSION, &ts->min_proto_version) ||
        ! parseTlsVersionSetting(settings, "max-version", TLS1_3_VERSION, &ts->max_proto_version))
        return false;

    if (ts->min_proto_version > ts->max_proto_version)
    {
        LOGF("TlsServer: min-version cannot be greater than max-version");
        return false;
    }

    int handshake_ms, delay_ms, jitter_ms;
    if (! readCountSetting(settings, "handshake-timeout-ms", kTlsServerDefaultHandshakeTimeoutMs, &handshake_ms) ||
        ! readCountSetting(
            settings, "fallback-intentional-delay-ms", kTlsServerDefaultFallbackIntentionalDelayMs, &delay_ms) ||
        ! readCountSetting(settings,
                           "fallback-intentional-delay-jitter-ms",
                           kTlsServerDefaultFallbackIntentionalDelayJitterMs,
                           &jitter_ms))
        return false;

    ts->handshake_timeout_ms   = (uint32_t) handshake_ms;
    ts->fallback_replay_config = (fallback_replay_config_t) {
        .delay_ms         = (uint32_t) delay_ms,
        .jitter_ms        = (uint32_t) jitter_ms,
        .max_batch_bytes  = kTlsServerMaxFallbackPendingBytes,
        .compact_ordinary = true,
        .zero_delay_mode  = kFallbackReplayImmediate,
    };
    if (delay_ms == 0 && jitter_ms > 0)
        LOGD("TlsServer: fallback-intentional-delay-jitter-ms is ignored because fallback-intentional-delay-ms is 0");

    return parseAlpns(ts, settings) && parseFallbackNode(ts, node, settings);
}

/* Check both paths once before creating worker contexts. OpenSSL still parses each complete file. */
static bool checkCredentialFile(const char *setting, const char *path)
{
    struct stat info;
    if (stat(path, &info) != 0)
    {
        const int error = errno;
        /* A PEM pasted into a path setting must never be echoed in a diagnostic. */
        if (strstr(path, "-----BEGIN ") != NULL || strpbrk(path, "\r\n") != NULL)
            LOGF("TlsServer: %s must be a file path. Save the PEM data in a file and use its path.", setting);
        else if (error == ENOENT)
            LOGF("TlsServer: %s \"%s\" not found. Check the file path.", setting, path);
        else
            LOGF("TlsServer: cannot access %s \"%s\" (%s)", setting, path, strerror(error));
        return false;
    }
    if (! S_ISREG(info.st_mode))
    {
        LOGF("TlsServer: %s \"%s\" must point to a regular file", setting, path);
        return false;
    }

    FILE *file = fopen(path, "rb");
    if (file == NULL)
    {
        LOGF("TlsServer: cannot open %s \"%s\" for reading (%s)", setting, path, strerror(errno));
        return false;
    }
    const bool readable = fgetc(file) != EOF;
    if (! readable)
    {
        if (ferror(file))
            LOGF("TlsServer: cannot read %s \"%s\" (%s)", setting, path, strerror(errno));
        else
            LOGF("TlsServer: %s \"%s\" is empty", setting, path);
    }
    fclose(file);
    return readable;
}

static SSL_CTX *createServerSslContext(tlsserver_tstate_t *ts, int worker)
{
    ssl_ctx_opt_t params = {.crt_file    = ts->cert_file,
                            .key_file    = ts->key_file,
                            .ca_file     = NULL,
                            .ca_path     = NULL,
                            .verify_peer = 0,
                            .endpoint    = kSslServer};

    ssl_ctx_status_t status;
    SSL_CTX         *ctx = sslCtxNewWithStatus(&params, &status);
    if (ctx == NULL)
    {
        switch (status)
        {
        case kSslCtxCertificateFailed:
            LOGF("TlsServer: cannot load cert-file \"%s\". Check that it contains a valid PEM certificate chain, "
                 "starting with the server certificate.",
                 ts->cert_file);
            break;
        case kSslCtxPrivateKeyFailed:
            LOGF("TlsServer: cannot load key-file \"%s\". Check that it contains a valid PEM private key "
                 "and that any passphrase is correct.",
                 ts->key_file);
            break;
        case kSslCtxKeyMismatch:
            LOGF("TlsServer: the private key in key-file \"%s\" does not match the first certificate in cert-file "
                 "\"%s\".",
                 ts->key_file,
                 ts->cert_file);
            break;
        default:
            goto fail;
        }
        ERR_clear_error();
        return NULL;
    }

    if (! SSL_CTX_set_min_proto_version(ctx, ts->min_proto_version) ||
        ! SSL_CTX_set_max_proto_version(ctx, ts->max_proto_version))
    {
        LOGE("TlsServer: failed to set TLS protocol version range");
        goto fail;
    }

    if (SSL_CTX_set_cipher_list(ctx, ts->ciphers) != 1)
    {
        LOGE("TlsServer: failed to set TLS cipher list \"%s\"", ts->ciphers);
        goto fail;
    }

    SSL_CTX_set_app_data(ctx, ts);
    SSL_CTX_set_info_callback(ctx, tlsserverInfoCallback);

    if (ts->record_shaping.enabled)
    {
        SSL_CTX_set_record_padding_callback(ctx, tlsserverRecordPaddingCallback);
        SSL_CTX_set_msg_callback(ctx, tlsserverRecordMessageCallback);
    }

    if (ts->prefer_server_ciphers)
    {
        SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }

#ifdef SSL_OP_NO_RENEGOTIATION
    // a mid-stream renegotiation would make SSL_write return WANT_READ, which
    // the synchronous mem-BIO encrypt loop cannot satisfy
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
#endif

    switch (ts->session_cache_mode)
    {
    case kTlsServerSessionCacheOff:
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        break;
    case kTlsServerSessionCacheBuiltin:
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
        SSL_CTX_sess_set_cache_size(ctx, (long) ts->session_cache_size);
        if (! SSL_CTX_set_session_id_context(ctx, ts->session_id_context, ts->session_id_context_len))
        {
            LOGE("TlsServer: failed to set TLS session id context");
            goto fail;
        }
        break;
    case kTlsServerSessionCacheNone:
    default:
        SSL_CTX_set_session_cache_mode(
            ctx, SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL_LOOKUP | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        break;
    }

    SSL_CTX_set_timeout(ctx, (long) ts->session_timeout);

    if (! ts->session_tickets)
    {
        /* TLS 1.3 switches to stateful tickets under NO_TICKET. Set their count separately. */
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
        if (SSL_CTX_set_num_tickets(ctx, 0) != 1)
        {
            LOGE("TlsServer: failed to disable TLS 1.3 session tickets");
            goto fail;
        }
    }

    if (ts->expected_sni != NULL)
    {
        if (ts->verbose)
        {
            LOGD("TlsServer: enabling exact SNI check for \"%s\"", ts->expected_sni);
        }
        SSL_CTX_set_tlsext_servername_callback(ctx, tlsserverOnServername);
        SSL_CTX_set_tlsext_servername_arg(ctx, ts);
        if (ts->fallback_node != NULL)
        {
            SSL_CTX_set_client_hello_cb(ctx, tlsserverOnClientHello, ts);
        }
    }

    if (ts->alpns_length > 0)
    {
        if (ts->verbose)
        {
            LOGD("TlsServer: enabling ALPN selection with %u configured protocol(s)", ts->alpns_length);
        }
        SSL_CTX_set_alpn_select_cb(ctx, tlsserverOnAlpnSelect, ts);
    }

    return ctx;

fail:
    LOGF("TlsServer: failed to create OpenSSL server context for worker %d", worker);
    tlsserverPrintSSLError();
    SSL_CTX_free(ctx);
    return NULL;
}

tunnel_t *tlsserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(tlsserver_tstate_t), sizeof(tlsserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    configureTunnelCallbacks(t);

    tlsserver_tstate_t *ts       = tunnelGetState(t);
    const cJSON        *settings = node->node_settings_json;

    if (! checkJsonIsObjectAndHasChild(settings))
    {
        LOGF("JSON Error: TlsServer->settings (object field) : The object was empty or invalid");
        goto fail;
    }

    char shaping_error[kTlsRecordShapingErrorSize];
    if (! tlsrecordshapingParse(settings, kTlsRecordShapingSenderServer, &ts->record_shaping, shaping_error))
    {
        LOGF("TlsServer: invalid tls13-record-shaping configuration: %s", shaping_error);
        goto fail;
    }

    if (! parseSettings(ts, node, settings) || ! checkCredentialFile("cert-file", ts->cert_file) ||
        ! checkCredentialFile("key-file", ts->key_file))
        goto fail;

    if (ts->fallback_node != NULL)
    {
        t->onDescribe = &tlsserverTunnelDescribe;
    }

    tlsserverInitializeSessionIdContext(ts, node);

    int worker_count = getWorkersCount();
    if (ts->verbose)
    {
        LOGD(
            "TlsServer: creating node \"%s\" cert-file=\"%s\" key-file=\"%s\" sni=\"%s\" min-version=%d max-version=%d "
            "ciphers=\"%s\" session-cache=%s session-cache-size=%d session-tickets=%d "
            "handshake-timeout-ms=%u fallback-intentional-delay-ms=%u fallback-intentional-delay-jitter-ms=%u "
            "select-alpns=%u tls13-record-shaping=%s workers=%d",
            node->name,
            ts->cert_file,
            ts->key_file,
            ts->expected_sni != NULL ? ts->expected_sni : "<none>",
            ts->min_proto_version,
            ts->max_proto_version,
            ts->ciphers,
            tlsserverSessionCacheName(ts->session_cache_mode),
            ts->session_cache_size,
            (int) ts->session_tickets,
            (unsigned int) ts->handshake_timeout_ms,
            (unsigned int) ts->fallback_replay_config.delay_ms,
            (unsigned int) ts->fallback_replay_config.jitter_ms,
            ts->alpns_length,
            tlsrecordshapingConfigModeName(&ts->record_shaping),
            worker_count);
    }

    ts->threadlocal_ssl_contexts = memoryAllocateZero((size_t) worker_count * sizeof(SSL_CTX *));

    for (int i = 0; i < worker_count; ++i)
    {
        ts->threadlocal_ssl_contexts[i] = createServerSslContext(ts, i);
        if (ts->threadlocal_ssl_contexts[i] == NULL)
        {
            goto fail;
        }
        if (ts->verbose)
        {
            LOGD("TlsServer: created OpenSSL server context for worker %d", i);
        }
    }

    return t;

fail:
    tlsserverTunnelDestroy(t, wwLifecycleStartupRollback());
    return NULL;
}
