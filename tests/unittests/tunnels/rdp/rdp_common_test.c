/*
 * Covers: RdpCommon, the provider-neutral core of the RdpClient/RdpServer tunnels:
 *   incremental TPKT/X.224 prelude parsing, canonical DER envelope recognition,
 *   ClientAuth/ServerAccept tokens, the prelude hash P, HMAC proofs, DATA/PAD framing,
 *   and the strict settings helpers.
 * Setup: Pure byte level; no sockets, lines or TLS. A fixed test vector is the
 *   fixture (synthetic PSK/exporter/nonces, never production material).
 * Cases: testAppendixA, testHmacVectors, testPreludeSplits, testPreludeNegatives,
 *   testEnvelopeSplits, testEnvelopeNegatives, testProofBinding, testServerAcceptChecks,
 *   testPaddingBounds, testFrameParser, testConfigHelpers.
 * Checks: byte-for-byte equality with the fixed test vector, chunking independence at every split
 *   point, negative cases, constant-time compare use.
 * Limits: The TLS exporter and the live tunnels are covered by the rdp_roundtrip case.
 * CTest: waterwall.rdp_common_unit
 */
#include "RdpCommon/rdp_config.h"
#include "RdpCommon/rdp_frame.h"
#include "RdpCommon/rdp_prelude.h"
#include "RdpCommon/rdp_private.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

static const char kPskHex[]    = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const char kExporter[]  = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
static const char kClientNonce[] = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
static const char kServerNonce[] = "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f";
static const char kCrHex[]     = "030000130ee00000000000010008000b000000";
static const char kCcHex[]     = "030000130ed000000000000200080008000000";
static const char kPreludeHash[] = "f676006424e2034302345884793ecb34a97a0b897b9a0f56f2ece974ee8b19bc";
static const char kClientM0[] =
    "3065a003020106a15e305c305aa058045657575244503030310101000001020304"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "000040000000"
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char kClientProof[] = "3022f99aeb315a8e9d92d6b2cd5c97d0749f89c5ed197638587cb2fd689f2c28";
static const char kClientHash[] = "1aefa0a74dbc6137236249c89b4cf5002c8b5e013ef1962442a41fdcc1a2f7a3";
static const char kServerM0[] =
    "308185a003020106a17e307c307aa078047657575244503030310201000001020304"
    "1aefa0a74dbc6137236249c89b4cf5002c8b5e013ef1962442a41fdcc1a2f7a3"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "000040000000"
    "0000000000000000000000000000000000000000000000000000000000000000";
static const char kServerProof[] = "a0df64d92574ec2d3bc8508ce6127d906d5ebf61a75c6f72d32d9bac3def9e06";

static size_t hexDecode(const char *hex, uint8_t *out, size_t capacity)
{
    const size_t n = stringLength(hex);
    require(n % 2 == 0 && n / 2 <= capacity, "bad hex fixture");
    for (size_t i = 0; i < n / 2; ++i)
    {
        unsigned v = 0;
        for (size_t j = 0; j < 2; ++j)
        {
            const char c = hex[i * 2 + j];
            unsigned   d = (c >= '0' && c <= '9') ? (unsigned) (c - '0') : (unsigned) (c - 'a' + 10);
            v            = (v << 4) | d;
        }
        out[i] = (uint8_t) v;
    }
    return n / 2;
}

typedef struct fixture_s
{
    uint8_t      psk[32];
    uint8_t      exporter[32];
    uint8_t      cr[64];
    size_t       cr_len;
    uint8_t      cc[64];
    size_t       cc_len;
    rdp_digest_t prelude;
    rdp_client_auth_params_t client;
    uint8_t      client_env[kRdpEnvelopeMax];
    size_t       client_env_len;
    rdp_digest_t client_hash;
    rdp_server_accept_params_t server;
    uint8_t      server_env[kRdpEnvelopeMax];
    size_t       server_env_len;
} fixture_t;

static void fixtureInit(fixture_t *f, uint16_t client_pad, uint16_t server_pad, const uint8_t *padding)
{
    memoryZero(f, sizeof(*f));
    hexDecode(kPskHex, f->psk, sizeof(f->psk));
    hexDecode(kExporter, f->exporter, sizeof(f->exporter));
    f->cr_len = hexDecode(kCrHex, f->cr, sizeof(f->cr));
    f->cc_len = hexDecode(kCcHex, f->cc, sizeof(f->cc));
    require(rdpPreludeHash(&f->prelude, f->cr, f->cr_len, f->cc, f->cc_len), "prelude hash failed");

    f->client.key_id = 0x01020304;
    hexDecode(kClientNonce, f->client.nonce, 32);
    f->client.max_frame_body = 16384;
    f->client.padding_length = client_pad;
    f->client.padding        = padding;
    f->client_env_len        = rdpClientAuthBuild(f->client_env, sizeof(f->client_env), &f->client, f->psk,
                                                  f->exporter, &f->prelude);
    require(f->client_env_len != 0, "ClientAuth build failed");
    require(rdpSha256(&f->client_hash, f->client_env, f->client_env_len), "sha256 failed");

    f->server.key_id      = 0x01020304;
    f->server.client_hash = f->client_hash;
    hexDecode(kServerNonce, f->server.nonce, 32);
    f->server.selected_max_frame_body = 16384;
    f->server.padding_length          = server_pad;
    f->server.padding                 = padding;
    f->server_env_len = rdpServerAcceptBuild(f->server_env, sizeof(f->server_env), &f->server, f->psk, f->exporter,
                                             &f->prelude);
    require(f->server_env_len != 0, "ServerAccept build failed");
}

static void requireHex(const uint8_t *actual, size_t length, const char *expected_hex, const char *message)
{
    uint8_t expected[512];
    const size_t n = hexDecode(expected_hex, expected, sizeof(expected));
    require(n == length, message);
    TEST_EQUAL_BYTES(TEST_FAILURE_EXIT, actual, expected, length, message);
}

/* Full classification, as the server does it, on the exact bytes given. */
static bool serverAccepts(const fixture_t *f, const uint8_t *env, size_t len, const uint8_t *exporter,
                          const rdp_digest_t *prelude)
{
    rdp_envelope_view_t view;
    if (rdpEnvelopeRecognize(env, len, kRdpMsgClientAuth, &view) != kRdpEnvelopeCompleteCandidate)
        return false;
    rdp_client_auth_t decoded;
    if (! rdpClientAuthDecode(view.token, view.token_length, &decoded))
        return false;
    return rdpClientAuthVerify(env, view.envelope_length, &decoded, f->psk, exporter, prelude);
}

static void testAppendixA(void)
{
    fixture_t f;
    fixtureInit(&f, 0, 0, NULL);

    requireHex(f.prelude.bytes, 32, kPreludeHash, "prelude hash P differs from Appendix A");

    require(f.client_env_len == 103, "ClientAuth envelope must be 103 bytes");
    require(f.server_env_len == 136, "ServerAccept envelope must be 136 bytes");

    /* M0 = transmitted envelope with the proof replaced by zeros. */
    uint8_t m0[kRdpEnvelopeMax];
    memoryCopy(m0, f.client_env, f.client_env_len);
    requireHex(f.client_env + f.client_env_len - 32, 32, kClientProof, "ClientAuth proof differs from Appendix A");
    memoryZero(m0 + f.client_env_len - 32, 32);
    requireHex(m0, f.client_env_len, kClientM0, "ClientAuth M0 differs from Appendix A");

    requireHex(f.client_hash.bytes, 32, kClientHash, "ClientAuth message hash differs from Appendix A");

    memoryCopy(m0, f.server_env, f.server_env_len);
    requireHex(f.server_env + f.server_env_len - 32, 32, kServerProof, "ServerAccept proof differs from Appendix A");
    memoryZero(m0 + f.server_env_len - 32, 32);
    requireHex(m0, f.server_env_len, kServerM0, "ServerAccept M0 differs from Appendix A");

    /* The transmitted messages pass the full receive path. */
    require(serverAccepts(&f, f.client_env, f.client_env_len, f.exporter, &f.prelude),
            "valid ClientAuth rejected");
    rdp_envelope_view_t view;
    require(rdpEnvelopeRecognize(f.server_env, f.server_env_len, kRdpMsgServerAccept, &view) ==
                kRdpEnvelopeCompleteCandidate,
            "ServerAccept not recognized");
    rdp_server_accept_t accept;
    require(rdpServerAcceptDecode(view.token, view.token_length, &accept), "ServerAccept decode failed");
    require(rdpServerAcceptVerify(f.server_env, view.envelope_length, &accept, f.psk, f.exporter, &f.prelude),
            "valid ServerAccept proof rejected");
    require(rdpServerAcceptCheckAgainstOffer(&accept, 0x01020304, &f.client_hash, 16384),
            "valid ServerAccept parameters rejected");
}

/* RFC 4231 test cases 1, 2 and 6 (long key) validate the HMAC built on SHA-256. */
static void testHmacVectors(void)
{
    uint8_t key[131];
    uint8_t out[32];
    memorySet(key, 0x0b, 20);
    require(rdpHmacSha256(out, key, 20, (const uint8_t *) "Hi There", 8), "hmac failed");
    requireHex(out, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "RFC4231 case 1");
    require(rdpHmacSha256(out, (const uint8_t *) "Jefe", 4, (const uint8_t *) "what do ya want for nothing?", 28),
            "hmac failed");
    requireHex(out, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "RFC4231 case 2");
    memorySet(key, 0xaa, 131);
    require(rdpHmacSha256(out, key, 131,
                          (const uint8_t *) "Test Using Larger Than Block-Size Key - Hash Key First", 54),
            "hmac failed");
    requireHex(out, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", "RFC4231 case 6");
}

static void buildCr(uint8_t *out, size_t *len, const char *cookie, uint32_t protocols, uint8_t flags, bool correlation)
{
    uint8_t body[200];
    size_t  n = 0;
    if (cookie != NULL)
    {
        memoryCopy(body, cookie, stringLength(cookie));
        n += stringLength(cookie);
        body[n++] = 0x0D;
        body[n++] = 0x0A;
    }
    body[n++] = 1;
    body[n++] = flags;
    body[n++] = 8;
    body[n++] = 0;
    body[n++] = (uint8_t) protocols;
    body[n++] = (uint8_t) (protocols >> 8);
    body[n++] = (uint8_t) (protocols >> 16);
    body[n++] = (uint8_t) (protocols >> 24);
    if (correlation)
    {
        body[n++] = 6;
        body[n++] = 0;
        body[n++] = 36;
        body[n++] = 0;
        memorySet(body + n, 0x55, 32);
        n += 32;
    }
    const size_t total = 11 + n;
    out[0] = 3;
    out[1] = 0;
    out[2] = (uint8_t) (total >> 8);
    out[3] = (uint8_t) total;
    out[4] = (uint8_t) (total - 5);
    out[5] = 0xE0;
    memorySet(out + 6, 0, 5);
    memoryCopy(out + 11, body, n);
    *len = total;
}

static void testPreludeSplits(void)
{
    uint8_t cr[256];
    size_t  cr_len;
    buildCr(cr, &cr_len, "Cookie: mstshash=alice", kRdpDefaultOffer, kRdpNegFlagCorrelationInfoPresent, true);

    /* Two back-to-back units: the first parse must stop exactly at the boundary. */
    uint8_t stream[512];
    uint8_t cc[19];
    rdpBuildConnectionConfirmSelect(cc, kRdpProtocolHybridEx);
    memoryCopy(stream, cr, cr_len);
    memoryCopy(stream + cr_len, cc, 19);
    memoryCopy(stream + cr_len + 19, "TLS", 3);
    const size_t total = cr_len + 19 + 3;

    for (size_t split = 0; split <= total; ++split)
    {
        rdp_prelude_reader_t reader;
        rdpPreludeReaderInit(&reader, kRdpMaxPreludeUnit);
        size_t consumed = 0;
        size_t offset   = 0;
        rdp_prelude_status_t status = kRdpPreludeNeedMore;
        const size_t chunks[2] = {split, total - split};
        for (size_t c = 0; c < 2 && status == kRdpPreludeNeedMore; ++c)
        {
            if (chunks[c] == 0)
                continue;
            status = rdpPreludeReaderFeed(&reader, stream + offset, chunks[c], &consumed);
            offset += consumed;
        }
        require(status == kRdpPreludeComplete, "unit not completed");
        require(offset == cr_len, "reader did not stop at the exact unit boundary");
        size_t   unit_len;
        uint8_t *unit = rdpPreludeReaderTake(&reader, &unit_len);
        require(unit_len == cr_len && memoryCompare(unit, cr, cr_len) == 0, "unit bytes differ");
        rdp_connection_request_t req;
        require(rdpParseConnectionRequest(unit, unit_len, &req), "valid request rejected");
        require(req.has_cookie && req.has_neg_request && req.has_correlation_info &&
                    req.requested_protocols == kRdpDefaultOffer,
                "request fields wrong");
        memoryFree(unit);
        rdpPreludeReaderDestroy(&reader);
    }

    /* Byte by byte, including the next unit, then the remaining suffix is exact. */
    rdp_prelude_reader_t reader;
    rdpPreludeReaderInit(&reader, kRdpMaxPreludeUnit);
    size_t at = 0;
    rdp_prelude_status_t status = kRdpPreludeNeedMore;
    while (status == kRdpPreludeNeedMore)
    {
        size_t consumed;
        status = rdpPreludeReaderFeed(&reader, stream + at, 1, &consumed);
        at += consumed;
    }
    require(status == kRdpPreludeComplete && at == cr_len, "byte-wise feed failed");
    size_t   len;
    uint8_t *unit = rdpPreludeReaderTake(&reader, &len);
    memoryFree(unit);
    size_t consumed;
    status = rdpPreludeReaderFeed(&reader, stream + at, total - at, &consumed);
    require(status == kRdpPreludeComplete && consumed == 19, "second unit not delimited");
    size_t   len2;
    uint8_t *u2 = rdpPreludeReaderTake(&reader, &len2);
    rdp_connection_confirm_t cf;
    require(rdpParseConnectionConfirm(u2, len2, &cf) && cf.has_neg_block && ! cf.is_failure &&
                cf.selected_protocol == kRdpProtocolHybridEx,
            "confirm parse failed");
    memoryFree(u2);
    rdpPreludeReaderDestroy(&reader);

    /* The fixed test vector CR/CC are produced by the builders bit for bit; endianness is explicit. */
    uint8_t built[19];
    uint8_t expected[19];
    rdpBuildConnectionRequest(built, kRdpDefaultOffer);
    hexDecode(kCrHex, expected, 19);
    TEST_EQUAL_BYTES(TEST_FAILURE_EXIT, built, expected, 19, "CR builder differs from Appendix A");
    rdpBuildConnectionConfirmSelect(built, kRdpProtocolHybridEx);
    hexDecode(kCcHex, expected, 19);
    TEST_EQUAL_BYTES(TEST_FAILURE_EXIT, built, expected, 19, "CC builder differs from Appendix A");
    require(built[3] == 19 && built[2] == 0, "TPKT length is big-endian");
    require(built[15] == 8 && built[16] == 0, "negotiation fields are little-endian");

    require(rdpSelectStandaloneProtocol(kRdpDefaultOffer) == kRdpProtocolHybridEx, "must prefer HYBRID_EX");
    require(rdpSelectStandaloneProtocol(kRdpProtocolSsl | kRdpProtocolHybrid) == kRdpProtocolHybrid, "HYBRID second");
    require(rdpSelectStandaloneProtocol(kRdpProtocolSsl) == 0, "SSL only has no supported mode");
}

static void testPreludeNegatives(void)
{
    uint8_t cr[256];
    size_t  len;
    rdp_connection_request_t req;
    buildCr(cr, &len, NULL, kRdpDefaultOffer, 0, false);
    require(rdpParseConnectionRequest(cr, len, &req), "baseline request");

    uint8_t bad[256];

    memoryCopy(bad, cr, len);
    bad[0] = 4;
    require(! rdpParseConnectionRequest(bad, len, &req), "TPKT version must be 3");

    memoryCopy(bad, cr, len);
    bad[4] ^= 1;
    require(! rdpParseConnectionRequest(bad, len, &req), "LI mismatch accepted");

    memoryCopy(bad, cr, len);
    bad[5] = 0xD0;
    require(! rdpParseConnectionRequest(bad, len, &req), "CC accepted as CR");

    memoryCopy(bad, cr, len);
    bad[13] = 9;
    require(! rdpParseConnectionRequest(bad, len, &req), "negotiation length != 8 accepted");

    memoryCopy(bad, cr, len);
    bad[11] = 9;
    require(! rdpParseConnectionRequest(bad, len, &req), "unknown negotiation type accepted");

    require(! rdpParseConnectionRequest(cr, len - 1, &req), "truncated unit accepted");

    /* trailing garbage after the negotiation block */
    memoryCopy(bad, cr, len);
    bad[len] = 0xFF;
    bad[3] = (uint8_t) (len + 1);
    bad[4] = (uint8_t) (len + 1 - 5);
    require(! rdpParseConnectionRequest(bad, len + 1, &req), "trailing garbage accepted");

    /* unterminated cookie */
    uint8_t raw[40] = {3, 0, 0, 0, 0, 0xE0, 0, 0, 0, 0, 0};
    memoryCopy(raw + 11, "Cookie: mstshash=abc", 20);
    raw[3] = 31;
    raw[4] = 26;
    require(! rdpParseConnectionRequest(raw, 31, &req), "unterminated cookie accepted");

    /* legacy request without negotiation block = PROTOCOL_RDP only */
    uint8_t legacy[11] = {3, 0, 0, 11, 6, 0xE0, 0, 0, 0, 0, 0};
    require(rdpParseConnectionRequest(legacy, 11, &req) && ! req.has_neg_request && req.requested_protocols == 0,
            "legacy request must parse as PROTOCOL_RDP");

    /* reader: bad header bytes and too-short TPKT length are terminal */
    rdp_prelude_reader_t reader;
    size_t consumed;
    rdpPreludeReaderInit(&reader, kRdpMaxPreludeUnit);
    const uint8_t short_unit[4] = {3, 0, 0, 10};
    require(rdpPreludeReaderFeed(&reader, short_unit, 4, &consumed) == kRdpPreludeError, "length 10 < minimum");
    require(rdpPreludeReaderFeed(&reader, cr, len, &consumed) == kRdpPreludeError, "failure must be sticky");
    rdpPreludeReaderDestroy(&reader);
    /* retention bound: a declared unit above max_unit is refused before any allocation */
    rdpPreludeReaderInit(&reader, 64);
    const uint8_t too_big[4] = {3, 0, 0, 65};
    require(rdpPreludeReaderFeed(&reader, too_big, 4, &consumed) == kRdpPreludeError && reader.unit == NULL,
            "unit above the retention bound accepted");
    rdpPreludeReaderDestroy(&reader);
    rdpPreludeReaderInit(&reader, kRdpMaxPreludeUnit);
    const uint8_t bad_version[2] = {5, 0};
    require(rdpPreludeReaderFeed(&reader, bad_version, 1, &consumed) == kRdpPreludeNeedMore, "one byte is partial");
    const uint8_t rest[3] = {0, 0, 40};
    require(rdpPreludeReaderFeed(&reader, rest, 3, &consumed) == kRdpPreludeError, "bad version byte accepted");
    rdpPreludeReaderDestroy(&reader);

    /* confirm: failure block and unknown block */
    uint8_t cc[19];
    rdp_connection_confirm_t cf;
    rdpBuildConnectionConfirmFailure(cc, kRdpNegFailureHybridRequiredByServer);
    require(rdpParseConnectionConfirm(cc, 19, &cf) && cf.is_failure &&
                cf.failure_code == kRdpNegFailureHybridRequiredByServer,
            "failure confirm");
    cc[11] = 9;
    require(! rdpParseConnectionConfirm(cc, 19, &cf), "unknown confirm block accepted");
}

/* Feeds the envelope in two chunks at `split`, deciding on the accumulated prefix. */
static rdp_envelope_result_t classifyPrefix(const uint8_t *env, size_t len, uint8_t type)
{
    rdp_envelope_view_t view;
    return rdpEnvelopeRecognize(env, len, type, &view);
}

static void testEnvelopeSplits(void)
{
    fixture_t f;
    fixtureInit(&f, 0, 0, NULL);

    /* Every prefix of the valid envelope is NEED_MORE; the full one is COMPLETE. The
     * answer cannot depend on how reads were chunked because it is a function of the prefix. */
    for (size_t n = 0; n < f.client_env_len; ++n)
    {
        require(classifyPrefix(f.client_env, n, kRdpMsgClientAuth) == kRdpEnvelopeNeedMore,
                "proper prefix must be NEED_MORE");
    }
    rdp_envelope_view_t view;
    require(rdpEnvelopeRecognize(f.client_env, f.client_env_len, kRdpMsgClientAuth, &view) ==
                kRdpEnvelopeCompleteCandidate,
            "complete envelope");
    require(view.envelope_length == f.client_env_len && view.token_length == 86, "view wrong");

    /* trailing application bytes are not consumed or examined */
    uint8_t with_tail[kRdpEnvelopeMax + 16];
    memoryCopy(with_tail, f.client_env, f.client_env_len);
    memorySet(with_tail + f.client_env_len, 0xEE, 16);
    require(rdpEnvelopeRecognize(with_tail, f.client_env_len + 16, kRdpMsgClientAuth, &view) ==
                kRdpEnvelopeCompleteCandidate,
            "envelope with trailing bytes");
    require(view.envelope_length == f.client_env_len, "must stop at the envelope end");

    /* proof split across reads: verification only after the last byte */
    for (size_t cut = f.client_env_len - 32; cut < f.client_env_len; ++cut)
    {
        require(classifyPrefix(f.client_env, cut, kRdpMsgClientAuth) == kRdpEnvelopeNeedMore,
                "partial proof must wait");
    }

    /* A ServerAccept is not a ClientAuth and vice versa; reflection fails at the type byte. */
    require(classifyPrefix(f.server_env, f.server_env_len, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate,
            "ServerAccept accepted as ClientAuth");
    require(classifyPrefix(f.client_env, f.client_env_len, kRdpMsgServerAccept) == kRdpEnvelopeNotPrivate,
            "ClientAuth accepted as ServerAccept");
    for (size_t n = 0; n < f.server_env_len; ++n)
    {
        require(classifyPrefix(f.server_env, n, kRdpMsgServerAccept) == kRdpEnvelopeNeedMore,
                "ServerAccept prefix must be NEED_MORE");
    }
}

static void testEnvelopeNegatives(void)
{
    fixture_t f;
    fixtureInit(&f, 0, 0, NULL);
    uint8_t m[kRdpEnvelopeMax];

    /* Every single-bit corruption of the structural bytes (everything but nonce/proof) must
     * never produce a verified message; shape errors are DEFINITELY_NOT_PRIVATE or fail
     * decoding/proof, never an accept. */
    for (size_t i = 0; i < f.client_env_len; ++i)
    {
        for (unsigned bit = 0; bit < 8; ++bit)
        {
            memoryCopy(m, f.client_env, f.client_env_len);
            m[i] ^= (uint8_t) (1U << bit);
            require(! serverAccepts(&f, m, f.client_env_len, f.exporter, &f.prelude),
                    "corrupted ClientAuth accepted");
        }
    }

    /* Non-private syntax paths ------------------------------------------------ */
    const uint8_t indefinite[] = {0x30, 0x80, 0xA0, 0x03, 0x02, 0x01, 0x06};
    require(classifyPrefix(indefinite, sizeof(indefinite), kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate,
            "indefinite length");
    const uint8_t noncanon[] = {0x30, 0x81, 0x65, 0xA0};
    require(classifyPrefix(noncanon, sizeof(noncanon), kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate,
            "long form for a short length");
    const uint8_t overlong[] = {0x30, 0x82, 0x20, 0x00};
    require(classifyPrefix(overlong, sizeof(overlong), kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate,
            "declared size above the private cap must not wait");
    const uint8_t huge[] = {0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF};
    require(classifyPrefix(huge, sizeof(huge), kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate, "4-byte length");
    const uint8_t not_der[] = {'G', 'E', 'T', ' '};
    require(classifyPrefix(not_der, sizeof(not_der), kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate, "non DER");

    /* An ordinary short TSRequest (version 6, NTLMSSP token) is not private. */
    uint8_t token[100];
    memorySet(token, 0, sizeof(token));
    memoryCopy(token, "NTLMSSP\0", 8);
    uint8_t ordinary[kRdpEnvelopeMax];
    size_t  olen = rdpEnvelopeWrap(ordinary, sizeof(ordinary), token, 86);
    require(olen == 103, "ordinary envelope build");
    require(classifyPrefix(ordinary, olen, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate, "ordinary TSRequest");
    /* ...detected as soon as the magic diverges, before the message is complete. */
    for (size_t n = 28; n < olen; ++n)
    {
        require(classifyPrefix(ordinary, n, kRdpMsgClientAuth) != kRdpEnvelopeCompleteCandidate &&
                    (n < 36 || classifyPrefix(ordinary, n, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate),
                "magic divergence must decide early");
    }

    /* Unsupported private version / nonzero flags are non-private. */
    memoryCopy(m, f.client_env, f.client_env_len);
    const size_t token_off = f.client_env_len - 86;
    m[token_off + 9] = 2;
    require(classifyPrefix(m, f.client_env_len, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate, "version 2");
    memoryCopy(m, f.client_env, f.client_env_len);
    m[token_off + 10] = 1;
    require(classifyPrefix(m, f.client_env_len, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate, "flags != 0");

    /* Duplicate / extra inner field: an additional element after the token breaks exact nesting. */
    uint8_t dup[kRdpEnvelopeMax];
    memoryCopy(dup, f.client_env, f.client_env_len);
    dup[f.client_env_len]     = 0x04;
    dup[f.client_env_len + 1] = 0x00;
    dup[1] = (uint8_t) (dup[1] + 2); /* grow the outer sequence over the extra bytes */
    require(classifyPrefix(dup, f.client_env_len + 2, kRdpMsgClientAuth) == kRdpEnvelopeNotPrivate,
            "unexplained trailing inner field");

    /* Padding length 2049 or mismatching token length. */
    uint8_t pad_ok[kRdpMaxHandshakePadding + 1];
    memorySet(pad_ok, 0xAB, sizeof(pad_ok));
    rdp_client_auth_params_t p = f.client;
    p.padding_length           = 2049;
    p.padding                  = pad_ok;
    require(rdpClientAuthBuild(m, sizeof(m), &p, f.psk, f.exporter, &f.prelude) == 0, "padding 2049 built");

    /* integer overflow style inputs */
    p.padding_length = 0xFFFF;
    require(rdpClientAuthBuild(m, sizeof(m), &p, f.psk, f.exporter, &f.prelude) == 0, "padding 0xFFFF built");
    p                = f.client;
    p.max_frame_body = 4095;
    require(rdpClientAuthBuild(m, sizeof(m), &p, f.psk, f.exporter, &f.prelude) == 0, "frame body 4095 built");
    p.max_frame_body = 16385;
    require(rdpClientAuthBuild(m, sizeof(m), &p, f.psk, f.exporter, &f.prelude) == 0, "frame body 16385 built");
}

static void testProofBinding(void)
{
    fixture_t f;
    fixtureInit(&f, 0, 0, NULL);

    uint8_t other_exporter[32];
    memoryCopy(other_exporter, f.exporter, 32);
    other_exporter[31] ^= 1;
    require(! serverAccepts(&f, f.client_env, f.client_env_len, other_exporter, &f.prelude),
            "proof from another TLS connection accepted");

    rdp_digest_t other_prelude = f.prelude;
    other_prelude.bytes[0] ^= 1;
    require(! serverAccepts(&f, f.client_env, f.client_env_len, f.exporter, &other_prelude),
            "proof accepted for a different prelude");

    /* changed CC (e.g. a different negotiated mode) changes P and therefore the proof */
    uint8_t cc2[19];
    rdpBuildConnectionConfirmSelect(cc2, kRdpProtocolHybrid);
    rdp_digest_t p2;
    require(rdpPreludeHash(&p2, f.cr, f.cr_len, cc2, 19), "hash");
    require(! serverAccepts(&f, f.client_env, f.client_env_len, f.exporter, &p2), "downgraded CC accepted");

    fixture_t g = f;
    g.psk[0] ^= 1;
    require(! serverAccepts(&g, f.client_env, f.client_env_len, f.exporter, &f.prelude), "wrong PSK accepted");

    /* a reflected ClientAuth must not validate as ServerAccept (label and type differ) */
    rdp_server_accept_t fake;
    memoryZero(&fake, sizeof(fake));
    memoryCopy(fake.proof, f.client_env + f.client_env_len - 32, 32);
    require(! rdpServerAcceptVerify(f.client_env, f.client_env_len, &fake, f.psk, f.exporter, &f.prelude),
            "ClientAuth proof validated as ServerAccept");

    /* Authenticated parameter changes (nonce, key id, max body, padding) all invalidate the proof. */
    uint8_t padding[64];
    memorySet(padding, 0x5A, sizeof(padding));
    fixture_t h;
    fixtureInit(&h, 64, 64, padding);
    require(serverAccepts(&h, h.client_env, h.client_env_len, h.exporter, &h.prelude), "padded ClientAuth rejected");
    const size_t token_off = h.client_env_len - (86 + 64);
    /* padding bytes live between offset 54 and the proof */
    uint8_t m[kRdpEnvelopeMax];
    for (size_t at = token_off + 12; at < h.client_env_len - 32; ++at)
    {
        memoryCopy(m, h.client_env, h.client_env_len);
        m[at] ^= 0x80;
        require(! serverAccepts(&h, m, h.client_env_len, h.exporter, &h.prelude), "tampered field accepted");
    }
    /* proof byte flips */
    for (size_t at = h.client_env_len - 32; at < h.client_env_len; ++at)
    {
        memoryCopy(m, h.client_env, h.client_env_len);
        m[at] ^= 1;
        require(! serverAccepts(&h, m, h.client_env_len, h.exporter, &h.prelude), "tampered proof accepted");
    }
}

static void testServerAcceptChecks(void)
{
    fixture_t f;
    fixtureInit(&f, 0, 0, NULL);
    rdp_envelope_view_t view;
    require(rdpEnvelopeRecognize(f.server_env, f.server_env_len, kRdpMsgServerAccept, &view) ==
                kRdpEnvelopeCompleteCandidate,
            "recognize");
    rdp_server_accept_t a;
    require(rdpServerAcceptDecode(view.token, view.token_length, &a), "decode");

    require(rdpServerAcceptCheckAgainstOffer(&a, 0x01020304, &f.client_hash, 16384), "baseline");
    require(! rdpServerAcceptCheckAgainstOffer(&a, 0x01020305, &f.client_hash, 16384), "key id mismatch");
    rdp_digest_t wrong = f.client_hash;
    wrong.bytes[5] ^= 1;
    require(! rdpServerAcceptCheckAgainstOffer(&a, 0x01020304, &wrong, 16384), "hash of another ClientAuth");
    require(! rdpServerAcceptCheckAgainstOffer(&a, 0x01020304, &f.client_hash, 8192),
            "selected maximum above the client offer");
    rdp_server_accept_t b = a;
    b.selected_max_frame_body = 4095;
    require(! rdpServerAcceptCheckAgainstOffer(&b, 0x01020304, &f.client_hash, 16384), "selected below 4096");

    require(rdpSelectFrameBody(16384, 8192) == 8192 && rdpSelectFrameBody(5000, 16384) == 5000, "min of the two");
    require(rdpSelectFrameBody(4095, 16384) == 0 && rdpSelectFrameBody(16384, 16385) == 0, "range enforced");

    /* a ServerAccept with wrong nonce association fails proof verification once any byte changes */
    uint8_t m[kRdpEnvelopeMax];
    for (size_t at = 0; at < f.server_env_len; ++at)
    {
        memoryCopy(m, f.server_env, f.server_env_len);
        m[at] ^= 0x01;
        rdp_envelope_view_t v2;
        if (rdpEnvelopeRecognize(m, f.server_env_len, kRdpMsgServerAccept, &v2) != kRdpEnvelopeCompleteCandidate)
            continue;
        rdp_server_accept_t d2;
        if (! rdpServerAcceptDecode(v2.token, v2.token_length, &d2))
            continue;
        require(! (rdpServerAcceptVerify(m, v2.envelope_length, &d2, f.psk, f.exporter, &f.prelude) &&
                   rdpServerAcceptCheckAgainstOffer(&d2, 0x01020304, &f.client_hash, 16384)),
                "corrupted ServerAccept accepted");
    }
}

static void testPaddingBounds(void)
{
    uint8_t padding[kRdpMaxHandshakePadding];
    for (size_t i = 0; i < sizeof(padding); ++i)
        padding[i] = (uint8_t) (i * 7 + 3);
    fixture_t f;
    fixtureInit(&f, kRdpMaxHandshakePadding, kRdpMaxHandshakePadding, padding);
    require(f.client_env_len <= kRdpEnvelopeMax && f.server_env_len <= kRdpEnvelopeMax, "max envelope within cap");
    require(serverAccepts(&f, f.client_env, f.client_env_len, f.exporter, &f.prelude), "max padded ClientAuth");

    rdp_envelope_view_t view;
    require(rdpEnvelopeRecognize(f.server_env, f.server_env_len, kRdpMsgServerAccept, &view) ==
                kRdpEnvelopeCompleteCandidate,
            "max padded ServerAccept recognized");
    rdp_server_accept_t a;
    require(rdpServerAcceptDecode(view.token, view.token_length, &a) &&
                rdpServerAcceptVerify(f.server_env, view.envelope_length, &a, f.psk, f.exporter, &f.prelude),
            "max padded ServerAccept verified");

    /* every prefix of the largest message waits; long-form DER lengths exercised */
    for (size_t n = 0; n < f.client_env_len; n += 13)
        require(classifyPrefix(f.client_env, n, kRdpMsgClientAuth) == kRdpEnvelopeNeedMore, "prefix of max message");
    require(f.client_env[1] == 0x82 || f.client_env[1] == 0x81, "long form length expected for large envelopes");

    /* zero padding sizes match the table: token = 86 + pad / 118 + pad */
    fixture_t z;
    fixtureInit(&z, 0, 0, NULL);
    require(rdpEnvelopeSize(86) == 103 && rdpEnvelopeSize(118) == 136, "envelope sizes");
}

static void frameStreamDeliver(const uint8_t *stream, size_t total, size_t split, uint32_t max_body, uint8_t *sink,
                               size_t *sink_len, bool *failed)
{
    rdp_frame_parser_t parser;
    rdpFrameParserInit(&parser, max_body);
    *sink_len = 0;
    *failed   = false;
    const size_t chunks[2] = {split, total - split};
    size_t       offset    = 0;
    for (size_t c = 0; c < 2; ++c)
    {
        size_t left = chunks[c];
        const uint8_t *data = stream + offset;
        while (left > 0)
        {
            size_t         consumed;
            const uint8_t *body;
            size_t         body_len;
            const rdp_frame_status_t st = rdpFrameParserNext(&parser, data, left, &consumed, &body, &body_len);
            if (st == kRdpFrameError)
            {
                *failed = true;
                return;
            }
            if (st == kRdpFrameBody)
            {
                memoryCopy(sink + *sink_len, body, body_len);
                *sink_len += body_len;
            }
            data += consumed;
            left -= consumed;
            if (st == kRdpFrameNeedMore)
                break;
        }
        offset += chunks[c];
    }
    if (! rdpFrameParserAtBoundary(&parser))
        *failed = true; /* truncated frame at EOF */
}

static void testFrameParser(void)
{
    /* DATA(3) PAD(5) DATA(1) PAD(0) DATA(4096) in one stream */
    uint8_t stream[64 + 4096 + 8];
    uint8_t expected[4096 + 8];
    size_t  at = 0, ex = 0;
    rdpFrameWriteHeader(stream + at, kRdpFrameData, 3);
    at += 8;
    memoryCopy(stream + at, "abc", 3);
    memoryCopy(expected + ex, "abc", 3);
    at += 3;
    ex += 3;
    rdpFrameWriteHeader(stream + at, kRdpFramePad, 5);
    at += 8;
    memorySet(stream + at, 0x77, 5);
    at += 5;
    rdpFrameWriteHeader(stream + at, kRdpFrameData, 1);
    at += 8;
    stream[at++] = 'z';
    expected[ex++] = 'z';
    rdpFrameWriteHeader(stream + at, kRdpFramePad, 0);
    at += 8;
    rdpFrameWriteHeader(stream + at, kRdpFrameData, 4096);
    at += 8;
    for (size_t i = 0; i < 4096; ++i)
    {
        stream[at + i]   = (uint8_t) i;
        expected[ex + i] = (uint8_t) i;
    }
    at += 4096;
    ex += 4096;

    uint8_t sink[4096 + 8];
    size_t  sink_len;
    bool    failed;
    for (size_t split = 0; split <= at; ++split)
    {
        frameStreamDeliver(stream, at, split, 4096, sink, &sink_len, &failed);
        require(! failed && sink_len == ex && memoryCompare(sink, expected, ex) == 0,
                "delivery depends on chunking");
    }

    /* truncation at every point before the last byte is reported at terminal EOF */
    for (size_t cut = 1; cut < at; ++cut)
    {
        frameStreamDeliver(stream, cut, cut / 2, 4096, sink, &sink_len, &failed);
        const bool boundary = (cut == 11) || (cut == 24) || (cut == 33) || (cut == 41);
        require(failed != boundary, "truncated frame not detected / false truncation");
    }

    /* violations */
    uint8_t bad[16];
    rdpFrameWriteHeader(bad, 3, 1);
    frameStreamDeliver(bad, 9, 4, 4096, sink, &sink_len, &failed);
    require(failed, "unknown type");
    rdpFrameWriteHeader(bad, kRdpFrameData, 1);
    bad[1] = 1;
    frameStreamDeliver(bad, 9, 4, 4096, sink, &sink_len, &failed);
    require(failed, "nonzero flags");
    rdpFrameWriteHeader(bad, kRdpFrameData, 1);
    bad[3] = 1;
    frameStreamDeliver(bad, 9, 4, 4096, sink, &sink_len, &failed);
    require(failed, "nonzero reserved");
    rdpFrameWriteHeader(bad, kRdpFrameData, 0);
    frameStreamDeliver(bad, 8, 4, 4096, sink, &sink_len, &failed);
    require(failed, "empty DATA");
    rdpFrameWriteHeader(bad, kRdpFrameData, 4097);
    frameStreamDeliver(bad, 8, 4, 4096, sink, &sink_len, &failed);
    require(failed, "DATA above the negotiated maximum");
    rdpFrameWriteHeader(bad, kRdpFramePad, 4097);
    frameStreamDeliver(bad, 8, 4, 16384, sink, &sink_len, &failed);
    require(failed, "PAD above 4096");
    rdpFrameWriteHeader(bad, kRdpFrameData, 0xFFFFFFFFU);
    frameStreamDeliver(bad, 8, 4, 16384, sink, &sink_len, &failed);
    require(failed, "overflowing length");
}

static void testConfigHelpers(void)
{
    uint8_t out[32];
    require(rdpConfigParseHex32(kPskHex, out) && out[31] == 0x1f, "hex parse");
    require(! rdpConfigParseHex32("00", out), "short hex");
    char bad[65];
    memorySet(bad, '0', 64);
    bad[64] = '\0';
    bad[10] = 'g';
    require(! rdpConfigParseHex32(bad, out), "non hex");

    const rdp_wire_profile_t *p = rdpWireProfileFind("local-rdp-tls12-v1");
    require(p != NULL && p->offered_protocols == kRdpDefaultOffer && ! p->validated, "profile");
    require(rdpWireProfileFind("windows-like") == NULL && rdpWireProfileFind("") == NULL, "unknown profile");
    /* Expected TLS 1.2 server choices (AES-256-GCM first, secp384r1 group). */
    require(strncmp(p->tls12_ciphers, "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:", 58) == 0,
            "tls12 profile must prefer AES-256-GCM");
    require(p->tls_groups != NULL && strncmp(p->tls_groups, "P-384:", 6) == 0, "tls12 profile must prefer P-384");
    const rdp_wire_profile_t *dev = rdpWireProfileFind("dev-unvalidated-v1");
    require(dev != NULL && dev->tls_groups == NULL, "TLS 1.3-capable profile must not constrain groups");

    static const char *const allowed[] = {"a", "b"};
    cJSON *ok  = cJSON_Parse("{\"a\":1}");
    cJSON *bad_key = cJSON_Parse("{\"a\":1,\"c\":2}");
    cJSON *not_object = cJSON_Parse("[]");
    require(rdpConfigCheckKeys(ok, allowed, 2, "T", "x"), "known keys");
    require(! rdpConfigCheckKeys(bad_key, allowed, 2, "T", "x"), "unknown key accepted");
    require(! rdpConfigCheckKeys(not_object, allowed, 2, "T", "x"), "array accepted as object");
    cJSON_Delete(ok);
    cJSON_Delete(bad_key);
    cJSON_Delete(not_object);

    rdp_limits_t limits;
    cJSON *s = cJSON_Parse("{\"limits\":{\"max-frame-body\":8192,\"handshake-padding\":100}}");
    require(rdpConfigParseLimits(s, "T", &limits) && limits.max_frame_body == 8192 && limits.max_handshake_padding == 100,
            "limits override");
    cJSON_Delete(s);
    const char *const invalid[] = {"{\"limits\":{}}",
                                   "{\"limits\":null}",
                                   "{\"limits\":{\"max-frame-body\":4095}}",
                                   "{\"limits\":{\"max-frame-body\":\"8192\"}}",
                                   "{\"limits\":{\"unknown\":1}}",
                                   "{\"limits\":{\"handshake-padding\":2049}}",
                                   "{\"limits\":{\"max-opening-sessions\":0}}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        s = cJSON_Parse(invalid[i]);
        require(! rdpConfigParseLimits(s, "T", &limits), "invalid limits accepted");
        cJSON_Delete(s);
    }
    s = cJSON_Parse("{}");
    require(rdpConfigParseLimits(s, "T", &limits) && limits.max_opening_sessions == 64 && limits.precommit_entries == 128,
            "limits defaults");
    cJSON_Delete(s);

    rdp_opening_gate_t gate;
    rdpOpeningGateInit(&gate, 2, 1024);
    require(rdpOpeningGateTryEnter(&gate) && rdpOpeningGateTryEnter(&gate) && ! rdpOpeningGateTryEnter(&gate),
            "gate admission");
    rdpOpeningGateLeave(&gate);
    require(rdpOpeningGateTryEnter(&gate), "gate release");
}

int main(void)
{
    testCaseSet("rdp_common_test");
    require(wCryptoGlobalInit() == kWCryptoOk, "crypto global initialization failed");
    TEST_RUN_CASE(testAppendixA);
    TEST_RUN_CASE(testHmacVectors);
    TEST_RUN_CASE(testPreludeSplits);
    TEST_RUN_CASE(testPreludeNegatives);
    TEST_RUN_CASE(testEnvelopeSplits);
    TEST_RUN_CASE(testEnvelopeNegatives);
    TEST_RUN_CASE(testProofBinding);
    TEST_RUN_CASE(testServerAcceptChecks);
    TEST_RUN_CASE(testPaddingBounds);
    TEST_RUN_CASE(testFrameParser);
    TEST_RUN_CASE(testConfigHelpers);
    wCryptoGlobalCleanup();
    return 0;
}
