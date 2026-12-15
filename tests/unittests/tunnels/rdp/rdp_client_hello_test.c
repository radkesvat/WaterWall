/*
 * Covers: the RdpClient ClientHello shaping of the wire profiles.
 * Setup: BoringSSL client objects configured exactly like RdpClient does (version range, accepted cipher list,
 * rdpclientApplyContextHello / rdpclientApplySslHello), driven over memory BIOs. The first flight is parsed byte
 * by byte; a second case runs full handshakes against an in-process BoringSSL server.
 * Cases: testProfileTable (settings of client-freerdp-ref-v1, the other profiles keep the provider default hello),
 *   testReferenceHello (record/legacy version, cipher order, extension order, groups, key_share, sigalgs, point
 *   formats, session id, SNI present/absent, session_ticket), testDefaultHelloUnchanged (existing profiles produce
 *   the provider default ClientHello), testAcceptanceNotWidened (advertised-but-not-accepted suites are
 *   refused, accepted suites still work, TLS 1.2 and 1.3).
 * Checks: wire bytes equal the profile's tables; no profile makes the client accept a suite it did not before.
 * Limits: the reference profile follows a FreeRDP-style hello and stays unvalidated.
 * CTest: waterwall.rdp_client_hello_unit
 */
#include "wwapi.h"

#include "RdpClient/hello_profile.h"
#include "RdpCommon/rdp_config.h"

#include "test_assert.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#ifndef RDP_TEST_CASE_DIR
#error RDP_TEST_CASE_DIR is required
#endif

enum
{
    kMaxItems = 64
};

typedef struct hello_s
{
    uint16_t record_version, client_version;
    size_t   session_id_length;
    uint16_t ciphers[kMaxItems];
    size_t   cipher_count;
    uint16_t ext[kMaxItems];
    size_t   ext_count;
    uint16_t groups[kMaxItems];
    size_t   group_count;
    uint16_t sigalgs[kMaxItems];
    size_t   sigalg_count;
    uint16_t versions[kMaxItems];
    size_t   version_count;
    uint8_t  point_formats[kMaxItems];
    size_t   point_format_count;
    uint16_t share_groups[kMaxItems];
    size_t   share_count;
    char     sni[64];
    bool     has_sni;
} hello_t;

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t) ((p[0] << 8) | p[1]);
}

/* Parses the first TLS record of a client flight; false on any structural problem. */
static bool parseHello(const uint8_t *p, size_t n, hello_t *h)
{
    memoryZero(h, sizeof(*h));
    if (n < 9 || p[0] != 0x16 || p[5] != 0x01)
    {
        return false;
    }
    h->record_version = rd16(p + 1);
    const size_t record_len = rd16(p + 3);
    if (5 + record_len > n)
    {
        return false;
    }
    const uint8_t *end = p + 5 + record_len;
    p += 9; /* record header + handshake header */
    if (end - p < 2 + 32 + 1)
    {
        return false;
    }
    h->client_version = rd16(p);
    p += 2 + 32;
    h->session_id_length = *p++;
    p += h->session_id_length;
    if (end - p < 2)
    {
        return false;
    }
    size_t len = rd16(p);
    p += 2;
    if ((len & 1) != 0 || (size_t) (end - p) < len || len / 2 > kMaxItems)
    {
        return false;
    }
    for (size_t i = 0; i < len; i += 2)
    {
        h->ciphers[h->cipher_count++] = rd16(p + i);
    }
    p += len;
    if (end - p < 1)
    {
        return false;
    }
    len = *p++;
    p += len;
    if (end - p < 2)
    {
        return false;
    }
    len = rd16(p);
    p += 2;
    if ((size_t) (end - p) != len)
    {
        return false;
    }
    while (p < end)
    {
        if (end - p < 4)
        {
            return false;
        }
        const uint16_t type = rd16(p);
        const size_t   elen = rd16(p + 2);
        p += 4;
        if ((size_t) (end - p) < elen || h->ext_count >= kMaxItems)
        {
            return false;
        }
        h->ext[h->ext_count++] = type;
        if (type == 0 && elen > 5)
        {
            const size_t name = rd16(p + 3);
            h->has_sni        = name < sizeof(h->sni) && 5 + name <= elen;
            if (h->has_sni)
            {
                memoryCopy(h->sni, p + 5, name);
                h->sni[name] = '\0';
            }
        }
        else if (type == 10 && elen >= 2)
        {
            for (size_t i = 2; i + 1 < elen && h->group_count < kMaxItems; i += 2)
            {
                h->groups[h->group_count++] = rd16(p + i);
            }
        }
        else if (type == 11 && elen >= 1)
        {
            for (size_t i = 1; i < elen && h->point_format_count < kMaxItems; i++)
            {
                h->point_formats[h->point_format_count++] = p[i];
            }
        }
        else if (type == 13 && elen >= 2)
        {
            for (size_t i = 2; i + 1 < elen && h->sigalg_count < kMaxItems; i += 2)
            {
                h->sigalgs[h->sigalg_count++] = rd16(p + i);
            }
        }
        else if (type == 43 && elen >= 1)
        {
            for (size_t i = 1; i + 1 < elen && h->version_count < kMaxItems; i += 2)
            {
                h->versions[h->version_count++] = rd16(p + i);
            }
        }
        else if (type == 51 && elen >= 2)
        {
            size_t i = 2;
            while (i + 4 <= elen && h->share_count < kMaxItems)
            {
                h->share_groups[h->share_count++] = rd16(p + i);
                i += 4 + rd16(p + i + 2);
            }
        }
        p += elen;
    }
    return true;
}

/* Mirrors createClientSslContext() of RdpClient. */
static SSL_CTX *makeClientContext(const rdp_wire_profile_t *profile)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    require(ctx != NULL, "client context");
    require(SSL_CTX_set_min_proto_version(ctx, profile->tls_min_version) &&
                SSL_CTX_set_max_proto_version(ctx, profile->tls_max_version) &&
                SSL_CTX_set_cipher_list(ctx, profile->tls12_ciphers) == 1,
            "client versions/ciphers");
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    require(rdpclientApplyContextHello(ctx, profile), "context hello profile");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static SSL *makeClientSsl(SSL_CTX *ctx, const rdp_wire_profile_t *profile, const char *sni)
{
    SSL *ssl = SSL_new(ctx);
    require(ssl != NULL, "client ssl");
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    require(rbio != NULL && wbio != NULL, "bios");
    BIO_set_mem_eof_return(rbio, -1);
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_connect_state(ssl);
    require(rdpclientApplySslHello(ssl, profile), "ssl hello profile");
    if (sni != NULL)
    {
        require(SSL_set_tlsext_host_name(ssl, sni) == 1, "sni");
    }
    return ssl;
}

static void firstFlight(const rdp_wire_profile_t *profile, const char *sni, hello_t *out)
{
    SSL_CTX *ctx = makeClientContext(profile);
    SSL     *ssl = makeClientSsl(ctx, profile, sni);
    const int rc = SSL_do_handshake(ssl);
    require(rc <= 0 && SSL_get_error(ssl, rc) == SSL_ERROR_WANT_READ, "client waits for the server");
    char          *data = NULL;
    const long     n    = BIO_get_mem_data(SSL_get_wbio(ssl), &data);
    require(n > 0 && parseHello((const uint8_t *) data, (size_t) n, out), "client hello parses");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

static bool sameU16(const uint16_t *a, size_t an, const uint16_t *b, size_t bn)
{
    return an == bn && memcmp(a, b, an * sizeof(uint16_t)) == 0;
}

static void testProfileTable(void)
{
    const rdp_wire_profile_t *ref = rdpWireProfileFind("client-freerdp-ref-v1");
    require(ref != NULL && ! ref->validated, "client reference profile exists and stays unvalidated");
    require(ref->tls_min_version == 0x0303 && ref->tls_max_version == 0x0304, "TLS 1.2 .. 1.3 like FreeRDP");
    require(ref->client.tls13_cipher_count == 3 && ref->client.tls13_ciphers[0] == 0x1302 &&
                ref->client.tls13_ciphers[1] == 0x1303 && ref->client.tls13_ciphers[2] == 0x1301,
            "TLS 1.3 suite order of FreeRDP");
    require(ref->client.tls12_cipher_count > 0 && ref->client.tls12_ciphers[0] == 0xc02c &&
                ref->client.tls12_ciphers[1] == 0xc030,
            "TLS 1.2 order starts with the AES-256 GCM suites");
    for (size_t i = 0; i < ref->client.sigalg_count; i++)
    {
        require(ref->client.sigalgs[i] != 0x0201 && ref->client.sigalgs[i] != 0x0203,
                "no SHA-1 signature algorithm is advertised");
    }
    for (size_t i = 0; i < ref->client.tls12_cipher_count; i++)
    {
        const uint16_t c = ref->client.tls12_ciphers[i];
        require(c != 0x000a && c != 0x0005 && c != 0x0004, "no 3DES/RC4/NULL suite is advertised");
    }
    require(ref->client.groups != NULL && strncmp(ref->client.groups, "X25519:", 7) == 0 &&
                strstr(ref->client.groups, "MLKEM") == NULL,
            "classical groups, X25519 first like FreeRDP");
    require(ref->client.session_ticket && ref->client.ec_point_format_count == 3, "ticket + point formats");
    /* the accepted set is not widened: it is the same AEAD-only string as the other profiles */
    require(strcmp(ref->tls12_ciphers, rdpWireProfileFind("dev-unvalidated-v1")->tls12_ciphers) == 0,
            "accepted TLS 1.2 suites are unchanged");

    const rdp_wire_profile_t *legacy[] = {rdpWireProfileFind("local-rdp-tls12-v1"),
                                          rdpWireProfileFind("dev-unvalidated-v1")};
    for (size_t i = 0; i < 2; i++)
    {
        require(legacy[i] != NULL && legacy[i]->client.groups == NULL && legacy[i]->client.sigalg_count == 0 &&
                    legacy[i]->client.tls13_cipher_count == 0 && legacy[i]->client.tls12_cipher_count == 0 &&
                    legacy[i]->client.extension_count == 0 && legacy[i]->client.ec_point_format_count == 0 &&
                    ! legacy[i]->client.session_ticket,
                "existing profiles keep the provider default hello");
    }
}

static void testReferenceHello(void)
{
    const rdp_wire_profile_t *ref = rdpWireProfileFind("client-freerdp-ref-v1");
    hello_t                   h;
    firstFlight(ref, "srv-rdp.test", &h);

    require(h.record_version == 0x0301 && h.client_version == 0x0303, "record 0x0301, legacy version 0x0303");
    require(h.session_id_length == 32, "32 byte session id (TLS 1.3 compatibility mode) like FreeRDP");
    require(h.cipher_count == 3 + ref->client.tls12_cipher_count, "cipher count");
    require(sameU16(h.ciphers, 3, ref->client.tls13_ciphers, 3), "TLS 1.3 suites first, in profile order");
    require(sameU16(h.ciphers + 3, h.cipher_count - 3, ref->client.tls12_ciphers, ref->client.tls12_cipher_count),
            "TLS 1.2 suites in profile order");

    /* every listed extension that BoringSSL can send is first and in profile order; the rest follows */
    static const uint16_t expected_ext[] = {0, 11, 10, 35, 23, 13, 43, 45, 51, 65281};
    require(sameU16(h.ext, h.ext_count, expected_ext, ARRAY_SIZE(expected_ext)), "extension order");
    static const uint16_t expected_groups[] = {0x001d, 0x0017, 0x0019, 0x0018};
    require(sameU16(h.groups, h.group_count, expected_groups, ARRAY_SIZE(expected_groups)), "supported_groups");
    require(h.share_count == 1 && h.share_groups[0] == 0x001d, "one key share, X25519");
    require(sameU16(h.sigalgs, h.sigalg_count, ref->client.sigalgs, ref->client.sigalg_count), "signature_algorithms");
    static const uint16_t expected_versions[] = {0x0304, 0x0303};
    require(sameU16(h.versions, h.version_count, expected_versions, 2), "supported_versions");
    require(h.point_format_count == 3 && h.point_formats[0] == 0 && h.point_formats[1] == 1 && h.point_formats[2] == 2,
            "ec_point_formats 0,1,2");
    require(h.has_sni && strcmp(h.sni, "srv-rdp.test") == 0, "SNI present when configured");

    hello_t no_sni;
    firstFlight(ref, NULL, &no_sni);
    require(! no_sni.has_sni && no_sni.ext_count + 1 == h.ext_count, "no SNI when none is configured");
    require(no_sni.ext[0] == 11, "order without SNI");
}

static void testDefaultHelloUnchanged(void)
{
    /* the provider default hello these profiles produce */
    static const uint16_t chrome12[] = {0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                                        0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
    hello_t               h;
    firstFlight(rdpWireProfileFind("local-rdp-tls12-v1"), "srv-rdp.test", &h);
    require(sameU16(h.ciphers, h.cipher_count, chrome12, ARRAY_SIZE(chrome12)), "tls12 profile cipher list");
    static const uint16_t ext12[] = {0, 23, 65281, 10, 11, 13};
    require(sameU16(h.ext, h.ext_count, ext12, ARRAY_SIZE(ext12)), "tls12 profile extension order");
    require(h.point_format_count == 1 && h.point_formats[0] == 0 && h.session_id_length == 0, "tls12 point formats");

    firstFlight(rdpWireProfileFind("dev-unvalidated-v1"), "srv-rdp.test", &h);
    require(h.cipher_count == 15 && h.ciphers[0] == 0x1301 && h.ciphers[1] == 0x1302 && h.ciphers[2] == 0x1303 &&
                h.ciphers[3] == 0xc02b,
            "dev profile cipher list");
    static const uint16_t ext13[] = {0, 23, 65281, 10, 11, 13, 51, 45, 43};
    require(sameU16(h.ext, h.ext_count, ext13, ARRAY_SIZE(ext13)), "dev profile extension order (no ticket)");
}

/* ---- in-process handshake ---- */
static void shuttle(SSL *from, SSL *to)
{
    char          *data = NULL;
    const long     n    = BIO_get_mem_data(SSL_get_wbio(from), &data);
    if (n > 0)
    {
        require(BIO_write(SSL_get_rbio(to), data, (int) n) == (int) n, "shuttle");
    }
    BIO_reset(SSL_get_wbio(from));
}

/* Returns the negotiated suite, or 0 when the client refused / the handshake failed. */
static uint16_t handshakeWith(const rdp_wire_profile_t *profile, int server_min, int server_max,
                              const char *server_ciphers, int *version)
{
    SSL_CTX *cctx = makeClientContext(profile);
    SSL     *c    = makeClientSsl(cctx, profile, "srv-rdp.test");

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    require(sctx != NULL, "server context");
    require(SSL_CTX_use_certificate_chain_file(sctx, RDP_TEST_CASE_DIR "/server.crt") == 1 &&
                SSL_CTX_use_PrivateKey_file(sctx, RDP_TEST_CASE_DIR "/server.key", SSL_FILETYPE_PEM) == 1,
            "server certificate");
    require(SSL_CTX_set_min_proto_version(sctx, (uint16_t) server_min) &&
                SSL_CTX_set_max_proto_version(sctx, (uint16_t) server_max),
            "server versions");
    if (server_ciphers != NULL)
    {
        require(SSL_CTX_set_cipher_list(sctx, server_ciphers) == 1, "server ciphers");
    }
    SSL *s = SSL_new(sctx);
    BIO *r = BIO_new(BIO_s_mem());
    BIO *w = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(r, -1);
    SSL_set_bio(s, r, w);
    SSL_set_accept_state(s);

    uint16_t result   = 0;
    bool     c_done   = false, s_done = false, failed = false;
    for (int round = 0; round < 20 && ! failed && ! (c_done && s_done); round++)
    {
        if (! c_done)
        {
            const int n = SSL_do_handshake(c);
            c_done      = n == 1;
            failed |= n <= 0 && SSL_get_error(c, n) != SSL_ERROR_WANT_READ && SSL_get_error(c, n) != SSL_ERROR_WANT_WRITE;
        }
        shuttle(c, s);
        if (! s_done && ! failed)
        {
            const int n = SSL_do_handshake(s);
            s_done      = n == 1;
            failed |= n <= 0 && SSL_get_error(s, n) != SSL_ERROR_WANT_READ && SSL_get_error(s, n) != SSL_ERROR_WANT_WRITE;
        }
        shuttle(s, c);
    }
    if (! failed && c_done && s_done)
    {
        result   = SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(c));
        *version = SSL_version(c);
    }
    ERR_clear_error();
    SSL_free(s);
    SSL_CTX_free(sctx);
    SSL_free(c);
    SSL_CTX_free(cctx);
    return result;
}

static void testAcceptanceNotWidened(void)
{
    const rdp_wire_profile_t *ref = rdpWireProfileFind("client-freerdp-ref-v1");
    int                       version = 0;

    /* positive controls: suites of the accepted set still negotiate */
    require(handshakeWith(ref, TLS1_2_VERSION, TLS1_2_VERSION, "ECDHE-RSA-AES256-GCM-SHA384", &version) == 0xc030 &&
                version == TLS1_2_VERSION,
            "TLS 1.2 AES-256-GCM works");
    require(handshakeWith(ref, TLS1_2_VERSION, TLS1_3_VERSION, NULL, &version) != 0 && version == TLS1_3_VERSION,
            "TLS 1.3 works");

    /* c013 / c014 are advertised (FreeRDP offers them) but not accepted: a server choosing them is refused */
    require(handshakeWith(ref, TLS1_2_VERSION, TLS1_2_VERSION, "ECDHE-RSA-AES128-SHA", &version) == 0,
            "an advertised but not accepted CBC suite must fail");
    require(handshakeWith(ref, TLS1_2_VERSION, TLS1_2_VERSION, "AES256-SHA", &version) == 0,
            "an advertised but not accepted RSA key exchange suite must fail");
    /* the same refusal holds for the profile that does not shape the hello */
    require(handshakeWith(rdpWireProfileFind("dev-unvalidated-v1"), TLS1_2_VERSION, TLS1_2_VERSION,
                          "ECDHE-RSA-AES128-SHA", &version) == 0,
            "default hello: same refusal");
}

int main(void)
{
    testCaseSet("rdp_client_hello_test");
    TEST_RUN_CASE(testProfileTable);
    TEST_RUN_CASE(testReferenceHello);
    TEST_RUN_CASE(testDefaultHelloUnchanged);
    TEST_RUN_CASE(testAcceptanceNotWidened);
    return 0;
}
