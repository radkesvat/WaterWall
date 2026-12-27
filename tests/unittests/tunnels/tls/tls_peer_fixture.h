#pragma once

#include "fixtures/managed_lines.h"

#include <openssl/ssl.h>

/* Memory peers speak TLS 1.3 to a production TLS node. The test target
 * provides the constructor so it needs only the applicable TLS headers. */
typedef struct tls_peer_s
{
    SSL_CTX  *context;
    SSL      *ssl;
    node_t    node;
    tunnel_t *tls;
    bool      server;
} tls_peer_t;

typedef enum tls_peer_shaping_e
{
    kTlsPeerUnshaped,
    kTlsPeerPadded,
    kTlsPeerDelayed
} tls_peer_shaping_t;

static void tlsPeerCreate(tls_peer_t *peer, bool server, tunnel_t *(*create)(node_t *), tls_peer_shaping_t shaping)
{
    *peer         = (tls_peer_t) {.server = server};
    peer->context = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    twfRequire(peer->context && SSL_CTX_set_min_proto_version(peer->context, TLS1_3_VERSION) &&
                   SSL_CTX_set_max_proto_version(peer->context, TLS1_3_VERSION),
               "TLS 1.3 memory peer setup");
    if (server)
        twfRequire(SSL_CTX_use_certificate_chain_file(peer->context, TLSSERVER_TEST_CERT_FILE) == 1 &&
                       SSL_CTX_use_PrivateKey_file(peer->context, TLSSERVER_TEST_KEY_FILE, SSL_FILETYPE_PEM) == 1,
                   "memory peer certificate");
    peer->ssl = SSL_new(peer->context);
    twfRequire(peer->ssl != NULL, "SSL peer");
    SSL_set_bio(peer->ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
    if (server)
        SSL_set_accept_state(peer->ssl);
    else
    {
        SSL_set_connect_state(peer->ssl);
        twfRequire(SSL_set_tlsext_host_name(peer->ssl, "tls.integration.test"), "client SNI");
    }

    cJSON *settings = cJSON_Parse("{\"sni\":\"tls.integration.test\"}");
    if (server)
        twfRequire(cJSON_AddFalseToObject(settings, "verify") != NULL, "unverified fixture client");
    else
        twfRequire(cJSON_AddStringToObject(settings, "cert-file", TLSSERVER_TEST_CERT_FILE) &&
                       cJSON_AddStringToObject(settings, "key-file", TLSSERVER_TEST_KEY_FILE),
                   "server certificate paths");
    if (shaping != kTlsPeerUnshaped)
    {
        const char *profile = shaping == kTlsPeerDelayed
                                  ? "{\"scope\":{\"first-application-records\":1024},"
                                    "\"outcomes\":[{\"probability\":100,\"delay\":{\"probability\":100,\"ms\":1000}}]}"
                                  : "{\"scope\":{\"first-application-records\":256},"
                                    "\"outcomes\":[{\"probability\":100,\"padding-bytes\":32}]}";
        twfRequire(cJSON_AddItemToObject(settings, "tls13-record-shaping", cJSON_Parse(profile)),
                   "TLS shaping fixture");
    }
    peer->node = (node_t) {.type               = (char *) (server ? "TlsClient" : "TlsServer"),
                           .name               = (char *) (server ? "outbound" : "inbound"),
                           .node_settings_json = settings};
    peer->tls  = create(&peer->node);
    twfRequire(peer->tls, "production TLS node setup");
}

static void tlsPeerDestroy(tls_peer_t *peer)
{
    peer->tls->onDestroy(peer->tls, wwLifecycleStartupRollback());
    cJSON_Delete(peer->node.node_settings_json);
    SSL_free(peer->ssl);
    SSL_CTX_free(peer->context);
    *peer = (tls_peer_t) {0};
}

static void tlsPeerAccept(tls_peer_t *peer, const uint8_t *bytes, uint32_t length)
{
    twfRequire(BIO_write(SSL_get_rbio(peer->ssl), bytes, (int) length) == (int) length,
               "TLS peer rejected a ciphertext fragment");
}

static void tlsPeerSubmit(tls_peer_t *peer, tunnel_t *wire, line_t *line)
{
    BIO         *bio = SSL_get_wbio(peer->ssl);
    const size_t n   = BIO_ctrl_pending(bio);
    if (! n)
        return;
    twfRequire(n <= 65536 && lineCanStartWork(line, wire), "TLS peer flight size or ownership");
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), n, 0);
    sbufSetLength(buf, (uint32_t) n);
    twfRequire(BIO_read(bio, sbufGetMutablePtr(buf), (int) n) == (int) n, "TLS peer BIO flight");
    if (peer->server)
        tunnelPrevDownstreamPayload(wire, line, buf);
    else
        tunnelNextUpstreamPayload(wire, line, buf);
}

static bool tlsPeerHandshake(tls_peer_t *peer)
{
    const int result = SSL_do_handshake(peer->ssl);
    twfRequire(result == 1 || SSL_get_error(peer->ssl, result) == SSL_ERROR_WANT_READ, "TLS negotiation failed");
    return result == 1;
}
