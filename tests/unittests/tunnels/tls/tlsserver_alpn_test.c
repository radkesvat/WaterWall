/*
 * Covers: TlsServer constructor validation, ALPN defaults, preferences and aliases,
 * and TLS 1.3 ticket issuance with and without the internal cache.
 * Setup: The real constructor loads the tls_roundtrip certificate and key. Each
 * negotiation uses a fresh OpenSSL client and server connected by a BIO pair.
 * Cases: testNegotiation, testSettings, testInvalidSettings, testCredentialFiles.
 * Checks: Negotiated ALPN, outgoing NewSessionTicket messages, parsed settings,
 * constructor refusal, credential diagnostics, and OpenSSL runtime initialization and cleanup.
 * Limits: No sockets, line callbacks or cross-worker operations.
 * CTest: waterwall.tlsserver_alpn_unit
 */
#include "TlsServer/structure.h"

#include "loggers/network_logger.h"
#include "test_assert.h"

#include <openssl/err.h>
#include <openssl/pem.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static tunnel_t *createServerWithFiles(node_t *node, const char *json, const char *cert, const char *key)
{
    static char name[]   = "server";
    static char type[]   = "TlsServer";
    cJSON      *settings = cJSON_Parse(json);
    require(settings != NULL && cJSON_AddStringToObject(settings, "cert-file", cert) != NULL &&
                cJSON_AddStringToObject(settings, "key-file", key) != NULL,
            "could not prepare TlsServer settings");
    *node            = (node_t) {.name = name, .type = type, .node_settings_json = settings};
    tunnel_t *server = tlsserverTunnelCreate(node);
    cJSON_Delete(settings);
    node->node_settings_json = NULL;
    return server;
}

static tunnel_t *createServer(node_t *node, const char *json)
{
    return createServerWithFiles(node, json, TLSSERVER_TEST_CERT_FILE, TLSSERVER_TEST_KEY_FILE);
}

static char credential_error[4096];

static void captureCredentialError(int level, const char *message, int length)
{
    require(level == LOG_LEVEL_FATAL && credential_error[0] == '\0', "expected a single fatal credential diagnostic");
    require(length > 0 && (size_t) length < sizeof(credential_error), "unexpected diagnostic length");
    memoryCopy(credential_error, message, (size_t) length);
    credential_error[length] = '\0';
}

static void expectCredentialError(const char *cert, const char *key, const char *setting, const char *reason)
{
    testCaseSet(reason);
    node_t node;
    credential_error[0] = '\0';
    ERR_clear_error();
    require(createServerWithFiles(&node, "{}", cert, key) == NULL, "accepted invalid TLS credentials");
    const char *path = strcmp(setting, "cert-file") == 0 ? cert : key;
    require(strstr(credential_error, setting) && strstr(credential_error, reason),
            "credential diagnostic omitted the setting or cause");
    if (! strchr(path, '\n'))
        require(strstr(credential_error, path) != NULL, "credential diagnostic omitted the path");
    require(! strstr(credential_error, "error:") && ! strstr(credential_error, "private-data") && ! ERR_peek_error(),
            "credential failure exposed file contents or leaked OpenSSL errors");
}

static void testCredentialFiles(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    require(logger != NULL, "credential logger setup failed");
    loggerSetHandler(logger, captureCredentialError);
    loggerSetLevel(logger, LOG_LEVEL_ERROR);

    expectCredentialError("missing.crt", TLSSERVER_TEST_KEY_FILE, "cert-file", "not found");
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, "missing.key", "key-file", "not found");
    /* Both paths must be checked before OpenSSL tries to parse this key as a certificate. */
    expectCredentialError(TLSSERVER_TEST_KEY_FILE, "missing.key", "key-file", "not found");
    expectCredentialError(".", TLSSERVER_TEST_KEY_FILE, "cert-file", "regular file");
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, ".", "key-file", "regular file");

    const char *path = "tlsserver-test.pem";
    FILE       *file = fopen(path, "wbx");
    require(file != NULL && fclose(file) == 0, "could not create empty PEM fixture");
    expectCredentialError(path, TLSSERVER_TEST_KEY_FILE, "cert-file", "empty");
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, path, "key-file", "empty");
    static const char broken_cert[] = "-----BEGIN CERTIFICATE-----\nprivate-data\n-----END CERTIFICATE-----\n";
    static const char broken_key[]  = "-----BEGIN PRIVATE KEY-----\nprivate-data\n-----END PRIVATE KEY-----\n";
    require(writeFile(path, broken_cert, sizeof(broken_cert) - 1), "could not write broken certificate");
    expectCredentialError(path, TLSSERVER_TEST_KEY_FILE, "cert-file", "PEM");
    require(writeFile(path, broken_key, sizeof(broken_key) - 1), "could not write broken key");
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, path, "key-file", "PEM");
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, broken_key, "key-file", "file path");
    expectCredentialError(TLSSERVER_TEST_KEY_FILE, TLSSERVER_TEST_CERT_FILE, "cert-file", "PEM");

    /* A different RSA key can fail during the load, before SSL_CTX_check_private_key. */
    EVP_PKEY_CTX *generator = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY     *other     = NULL;
    require(generator && EVP_PKEY_keygen_init(generator) == 1 && EVP_PKEY_keygen(generator, &other) == 1,
            "could not generate unrelated key");
    file = fopen(path, "wb");
    require(file && PEM_write_PrivateKey(file, other, NULL, NULL, 0, NULL, NULL) == 1 && fclose(file) == 0,
            "could not write unrelated key");
    EVP_PKEY_free(other);
    EVP_PKEY_CTX_free(generator);
    expectCredentialError(TLSSERVER_TEST_CERT_FILE, path, "key-file", "does not match");
    require(strstr(credential_error, "cert-file") && strstr(credential_error, TLSSERVER_TEST_CERT_FILE),
            "mismatch did not identify both files");
    require(remove(path) == 0, "could not remove PEM fixture");
    networkloggerDestroy();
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
    testCredentialFiles();
    GSTATE.workers_count = saved_workers;

    wCryptoGlobalCleanup();
    require(GSTATE.flag_openssl_initialized == 0, "crypto cleanup did not clean up OpenSSL");
    return 0;
}
