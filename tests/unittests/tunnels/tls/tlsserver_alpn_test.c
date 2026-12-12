/*
 * Covers: TlsServer constructor validation, ALPN defaults, preferences and aliases,
 * and TLS 1.3 ticket issuance with and without the internal cache.
 * Setup: The real constructor loads the tls_roundtrip certificate and key. Each
 * negotiation uses a fresh OpenSSL client and server connected by a BIO pair.
 * Cases: testNegotiation, testSettings, testInvalidSettings.
 * Checks: Negotiated ALPN, outgoing NewSessionTicket messages, parsed settings,
 * constructor refusal, and OpenSSL runtime initialization and cleanup.
 * Limits: No sockets, line callbacks or cross-worker operations.
 * CTest: waterwall.tlsserver_alpn_unit
 */
#include "TlsServer/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static tunnel_t *createServer(node_t *node, const char *json)
{
    static char name[]   = "server";
    static char type[]   = "TlsServer";
    cJSON      *settings = cJSON_Parse(json);
    require(settings != NULL && cJSON_AddStringToObject(settings, "cert-file", TLSSERVER_TEST_CERT_FILE) != NULL &&
                cJSON_AddStringToObject(settings, "key-file", TLSSERVER_TEST_KEY_FILE) != NULL,
            "could not prepare TlsServer settings");
    *node            = (node_t) {.name = name, .type = type, .node_settings_json = settings};
    tunnel_t *server = tlsserverTunnelCreate(node);
    cJSON_Delete(settings);
    node->node_settings_json = NULL;
    return server;
}

static void countTickets(int write_p, int version, int type, const void *buf, size_t length, SSL *ssl, void *arg)
{
    discard version;
    discard ssl;
    if (write_p && type == SSL3_RT_HANDSHAKE && length > 0 && *(const uint8_t *) buf == SSL3_MT_NEWSESSION_TICKET)
        ++*(unsigned int *) arg;
}

static void advanceHandshake(SSL *ssl)
{
    if (SSL_is_init_finished(ssl))
        return;
    int result = SSL_do_handshake(ssl);
    if (result != 1)
    {
        int error = SSL_get_error(ssl, result);
        require(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE, "TLS handshake failed");
    }
}

static void testNegotiation(const char *json, const char *offer, const char *expected, bool tickets_enabled)
{
    testCaseSet(json);
    node_t    node;
    tunnel_t *server = createServer(&node, json);
    require(server != NULL, "valid TlsServer settings were rejected");
    tlsserver_tstate_t *ts  = tunnelGetState(server);
    SSL_CTX            *ctx = SSL_CTX_new(TLS_client_method());
    require(ctx != NULL && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
                SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1,
            "TLS 1.3 client setup failed");

    SSL *client    = SSL_new(ctx);
    SSL *peer      = SSL_new(ts->threadlocal_ssl_contexts[0]);
    BIO *client_io = NULL;
    BIO *peer_io   = NULL;
    require(client != NULL && peer != NULL && BIO_new_bio_pair(&client_io, 0, &peer_io, 0) == 1,
            "TLS test pair allocation failed");
    SSL_set_bio(client, client_io, client_io);
    SSL_set_bio(peer, peer_io, peer_io);
    SSL_set_connect_state(client);
    SSL_set_accept_state(peer);
    require(SSL_set_alpn_protos(client, (const unsigned char *) offer, (unsigned int) stringLength(offer)) == 0,
            "could not set client ALPN offer");

    unsigned int tickets = 0;
    SSL_set_msg_callback(peer, countTickets);
    SSL_set_msg_callback_arg(peer, &tickets);
    for (unsigned int i = 0; i < 16 && (! SSL_is_init_finished(client) || ! SSL_is_init_finished(peer)); ++i)
    {
        advanceHandshake(client);
        advanceHandshake(peer);
    }
    require(SSL_is_init_finished(client) && SSL_is_init_finished(peer), "TLS handshake did not finish");
    require((tickets != 0) == tickets_enabled, "TLS 1.3 NewSessionTicket emission disagrees with session-tickets");
    if (! tickets_enabled)
        require((SSL_get_options(peer) & SSL_OP_NO_TICKET) != 0, "TLS 1.2 ticket suppression lost");

    const unsigned char *selected = NULL;
    unsigned int         length   = 0;
    SSL_get0_alpn_selected(client, &selected, &length);
    if (expected == NULL)
        require(selected == NULL && length == 0, "ALPN should have remained unnegotiated");
    else
        require(selected != NULL && length == stringLength(expected) && memoryEqual(selected, expected, length),
                "negotiated ALPN did not follow server preference");

    SSL_free(peer);
    SSL_free(client);
    SSL_CTX_free(ctx);
    tlsserverTunnelDestroy(server, wwLifecycleStartupRollback());
}

static void testSettings(void)
{
    testCaseSet("TlsServer defaults");
    node_t    node;
    tunnel_t *server = createServer(&node, "{}");
    require(server != NULL, "default settings were rejected");
    tlsserver_tstate_t *ts = tunnelGetState(server);
    require(ts->handshake_timeout_ms == 60000 && ts->session_timeout == 300 &&
                ts->session_cache_mode == kTlsServerSessionCacheNone && ts->session_cache_size == 20480 &&
                ts->session_tickets && ! ts->prefer_server_ciphers && ! ts->verbose &&
                ts->fallback_replay_config.delay_ms == 7 && ts->fallback_replay_config.jitter_ms == 1,
            "TlsServer defaults changed");
    tlsserverTunnelDestroy(server, wwLifecycleStartupRollback());

    testCaseSet("TlsServer explicit zero deadline and cache size precedence");
    server =
        createServer(&node, "{\"handshake-timeout-ms\":0,\"session-cache\":\"builtin:20\",\"session-cache-size\":17}");
    require(server != NULL, "valid explicit settings were rejected");
    ts = tunnelGetState(server);
    require(ts->handshake_timeout_ms == 0 && ts->session_cache_mode == kTlsServerSessionCacheBuiltin &&
                SSL_CTX_sess_get_cache_size(ts->threadlocal_ssl_contexts[0]) == 17,
            "explicit settings lost");
    tlsserverTunnelDestroy(server, wwLifecycleStartupRollback());
}

static void testInvalidSettings(void)
{
    static const char *const invalid[] = {
        "{\"handshake-timeout-ms\":0.5}",
        "{\"handshake-timeout-ms\":2147483648}",
        "{\"handshake-timeout-ms\":\"0\"}",
        "{\"fallback-intentional-delay-ms\":-1}",
        "{\"fallback-intentional-delay-jitter-ms\":0.0}",
        "{\"session-timeout\":false}",
        "{\"session-cache\":false}",
        "{\"session-cache\":\"builtin:2147483648\"}",
        "{\"session-cache\":\"builtin:\"}",
        "{\"session-cache-size\":0.1}",
        "{\"session-tickets\":\"false\"}",
        "{\"prefer-server-ciphers\":1}",
        "{\"verbose\":null}",
        "{\"sni\":true}",
        "{\"ciphers\":123}",
        "{\"min-version\":1.3}",
        "{\"max-version\":\"1.3\\u0000x\"}",
        "{\"select-alpns\":[\"h2\"],\"alpns\":[\"http/1.1\"]}",
        "{\"select-alpns\":[\"h2\",{}]}",
        "{\"select-alpns\":[\"h2\\u0000x\"]}",
        "{\"alpns\":null}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        testCaseSet(invalid[i]);
        node_t node;
        require(createServer(&node, invalid[i]) == NULL, "invalid TlsServer settings silently accepted");
    }
}

int main(void)
{
    testCaseSet("tlsserver_alpn_test");
    require(wCryptoGlobalInit() == kWCryptoOk, "crypto global initialization failed");
    require(GSTATE.flag_openssl_initialized != 0, "crypto initialization did not initialize OpenSSL");
    SSL_CTX *ctx = sslCtxNew(NULL);
    require(ctx != NULL, "OpenSSL context construction failed after crypto initialization");
    SSL_CTX_free(ctx);

    const unsigned int saved_workers = GSTATE.workers_count;
    GSTATE.workers_count             = 1;
    const char *both                 = "\x08http/1.1\x02h2";
    testNegotiation("{}", "\x02h2\x08http/1.1", "http/1.1", true);
    testNegotiation("{}", "\x02h2", NULL, true);
    testNegotiation("{\"select-alpns\":[\"h2\",\"http/1.1\"]}", both, "h2", true);
    testNegotiation("{\"alpns\":[{\"value\":\"h2\"},\"http/1.1\"]}", both, "h2", true);
    testNegotiation("{\"select-alpns\":[],\"alpns\":[\"h2\"]}", both, "h2", true);
    testNegotiation("{\"select-alpns\":[\"h2\"],\"alpns\":[]}", both, "h2", true);
    testNegotiation("{\"select-alpns\":[]}", both, NULL, true);
    testNegotiation("{\"alpns\":[\"h2\"]}", "\x08http/1.1", NULL, true);
    testNegotiation("{\"select-alpns\":[\"h2\",\"http/1.1\"]}", "\x03xyz", NULL, true);
    testNegotiation("{\"session-cache\":\"builtin\",\"session-tickets\":true}", both, "http/1.1", true);
    testNegotiation("{\"session-cache\":\"builtin\",\"session-tickets\":false}", both, "http/1.1", false);
    testNegotiation("{\"session-tickets\":false}", both, "http/1.1", false);
    testSettings();
    testInvalidSettings();
    GSTATE.workers_count = saved_workers;

    wCryptoGlobalCleanup();
    require(GSTATE.flag_openssl_initialized == 0, "crypto cleanup did not clean up OpenSSL");
    return 0;
}
