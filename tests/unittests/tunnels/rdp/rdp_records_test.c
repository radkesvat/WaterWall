/*
 * Covers: RdpServer retained-record store (bounds, order) and TLS record grouping through the
 * RdpTlsEngine. One SSL_write per retained record yields one TLS record, and one
 * SSL_read returns exactly one record even when all ciphertext is fed in a single burst.
 * Setup: two real OpenSSL engines (client/server) joined in-process. Checks: replayed grouping
 * equals original grouping for 100/5000/16384/1 byte records, the fed-all-at-once case, retry
 * result codes stay inert on the memory BIO, and the record store refuses overflow before copying.
 */
#include "wwapi.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "RdpServer/structure.h"

#ifndef RDP_TEST_CASE_DIR
#error RDP_TEST_CASE_DIR is required
#endif

static buffer_pool_t *gpool;

static void shuttle(rdp_tls_t *from, rdp_tls_t *to)
{
    sbuf_t *out;
    while ((out = rdptlsTakeOutput(from)) != NULL)
        require(rdptlsFeed(to, out), "feed");
}

static void testRecordStore(void)
{
    rdp_limits_t limits = {.precommit_entries = 3, .precommit_bytes = 100, .precommit_charge = 100000};
    rdpserver_records_t r = {0};
    uint8_t a[40], b[40], c[40];
    memorySet(a, 1, sizeof a);
    memorySet(b, 2, sizeof b);
    memorySet(c, 3, sizeof c);
    require(rdpserverRecordsAdd(&r, a, 40, &limits) && rdpserverRecordsAdd(&r, b, 40, &limits), "add within bounds");
    require(! rdpserverRecordsAdd(&r, c, 40, &limits), "byte bound must refuse (80+40>100)");
    require(r.count == 2 && r.bytes == 80, "refusal must not change the store");
    require(! rdpserverRecordsAdd(&r, c, 0, &limits), "empty record refused");
    require(r.items[0].data[0] == 1 && r.items[1].data[0] == 2, "order preserved");
    require(rdpserverRecordsAdd(&r, c, 20, &limits), "third fits");
    require(! rdpserverRecordsAdd(&r, c, 1, &limits), "entry bound must refuse");
    rdpserverRecordsFree(&r);
    /* charge bound is enforced independently of the byte bound */
    rdp_limits_t tight = {.precommit_entries = 100, .precommit_bytes = 100000, .precommit_charge = 200};
    rdpserver_records_t q = {0};
    require(rdpserverRecordsAdd(&q, a, 40, &tight) && rdpserverRecordsAdd(&q, b, 40, &tight), "charge fits twice");
    require(! rdpserverRecordsAdd(&q, c, 40, &tight) && q.count == 2, "charge bound refuses (descriptor + rounding counted)");
    rdpserverRecordsFree(&q);
    require(r.count == 0 && r.items == NULL, "free resets");
}

/* Moves everything the SSL object wrote (external end of its BIO pair) into the peer's external end. */
static size_t moveBytes(BIO *from, BIO *to)
{
    uint8_t chunk[2048];
    size_t  total = 0;
    int     n;
    while (BIO_ctrl_pending(from) > 0 && (n = BIO_read(from, chunk, sizeof chunk)) > 0)
    {
        int off = 0;
        while (off < n)
        {
            const int w = BIO_write(to, chunk + off, n - off);
            require(w > 0, "peer pair is large enough");
            off += w;
        }
        total += (size_t) n;
    }
    return total;
}

/* Forced WANT_WRITE: the client's output BIO pair holds only 3000 bytes, so a 16384-byte record
 * cannot be written in one go. Retry with the unchanged pointer/length after draining must neither
 * drop nor duplicate bytes, and the peer must see exactly one record per successful write. */
static void testWriteRetry(SSL_CTX *sctx, SSL_CTX *cctx)
{
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(cctx, TLS1_3_VERSION);
    rdp_tls_t c = {.ssl = SSL_new(cctx)}, s = {.ssl = SSL_new(sctx)};
    require(c.ssl != NULL && s.ssl != NULL, "ssl objects");
    BIO *c_int, *c_ext, *s_int, *s_ext;
    require(BIO_new_bio_pair(&c_int, 3000, &c_ext, 1 << 20) == 1, "client pair");
    require(BIO_new_bio_pair(&s_int, 1 << 20, &s_ext, 1 << 20) == 1, "server pair");
    SSL_set_connect_state(c.ssl);
    SSL_set_accept_state(s.ssl);
    SSL_set_bio(c.ssl, c_int, c_int);
    SSL_set_bio(s.ssl, s_int, s_int);
    for (int i = 0; i < 40; ++i)
    {
        rdptlsHandshake(&c);
        moveBytes(c_ext, s_ext);
        rdptlsHandshake(&s);
        moveBytes(s_ext, c_ext);
    }
    require(rdptlsHandshake(&c) == kRdpTlsHandshakeDone && rdptlsHandshake(&s) == kRdpTlsHandshakeDone, "pair handshake");
    moveBytes(s_ext, c_ext);
    moveBytes(c_ext, s_ext);

    static uint8_t records[4][16384];
    const size_t   sizes[4] = {16384, 9000, 16384, 100};
    for (int r = 0; r < 4; ++r)
        for (size_t i = 0; i < sizes[r]; ++i)
            records[r][i] = (uint8_t) (r * 61 + i * 7);
    unsigned retries = 0;
    for (int r = 0; r < 4; ++r)
    {
        rdp_tls_write_t result;
        unsigned        guard = 0;
        while ((result = rdptlsWriteRecord(&c, records[r], sizes[r])) == kRdpTlsWriteRetry)
        {
            ++retries;
            require(++guard < 64, "retry must make progress after draining");
            moveBytes(c_ext, s_ext); /* drain output capacity, then retry the SAME pointer and length */
        }
        require(result == kRdpTlsWriteOk, "record written");
        moveBytes(c_ext, s_ext);
    }
    require(retries > 0, "the bounded output BIO must have forced at least one retry");
    static uint8_t out[16384];
    for (int r = 0; r < 4; ++r)
    {
        size_t got = 0;
        require(rdptlsRead(&s, out, sizeof out, &got) == kRdpTlsReadData, "read");
        require(got == sizes[r] && memcmp(out, records[r], got) == 0, "record intact, in order, not duplicated");
    }
    size_t got = 0;
    require(rdptlsRead(&s, out, sizeof out, &got) == kRdpTlsReadIdle, "no duplicate record");
    rdptlsDestroy(&c);
    rdptlsDestroy(&s);
    (void) c_ext;
    (void) s_ext;
    BIO_free(c_ext);
    BIO_free(s_ext);
    printf("write retry: %u retries, 4 records intact\n", retries);
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testCaseSet("rdp_records_test");
    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *small = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large, medium, small, 4, 65536, MEDIUM_BUFFER_SIZE_RAM_HIGH, 4096,
                                           65536, 65536);
    bufferpoolUpdateAllocationPaddings(pool, 64, 64, 64, 64);
    gpool = pool;
    GSTATE.shortcut_buffer_pools = &pool;
    testWorkerBindWID(0);

    testRecordStore();

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    require(sctx && cctx, "contexts");
    require(SSL_CTX_use_certificate_chain_file(sctx, RDP_TEST_CASE_DIR "/server.crt") == 1, "cert");
    require(SSL_CTX_use_PrivateKey_file(sctx, RDP_TEST_CASE_DIR "/server.key", SSL_FILETYPE_PEM) == 1, "key");
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    for (int version = 0; version < 2; ++version)
    {
        const int v = version == 0 ? TLS1_3_VERSION : TLS1_2_VERSION;
        SSL_CTX_set_min_proto_version(sctx, v);
        SSL_CTX_set_max_proto_version(sctx, v);
        SSL_CTX_set_min_proto_version(cctx, v);
        SSL_CTX_set_max_proto_version(cctx, v);
        rdp_tls_t c, s;
        require(rdptlsInit(&c, cctx, gpool, false) && rdptlsInit(&s, sctx, gpool, true), "engines");
        /* The first TLS 1.2 server flight (ServerHello..ServerHelloDone) leaves as ONE plaintext
         * handshake record like Windows Schannel; TLS 1.3 output is not rewritten. */
        rdptlsHandshake(&c);
        shuttle(&c, &s);
        rdptlsHandshake(&s);
        {
            sbuf_t *o;
            size_t  records = 0, messages = 0;
            while ((o = rdptlsTakeOutput(&s)) != NULL)
            {
                const uint8_t *q = sbufGetRawPtr(o);
                const size_t   n = sbufGetLength(o);
                size_t         pos = 0;
                while (pos + 5 <= n)
                {
                    const size_t rl = ((size_t) q[pos + 3] << 8) | q[pos + 4];
                    require(pos + 5 + rl <= n, "output holds whole records");
                    ++records;
                    if (v == TLS1_2_VERSION && q[pos] == 22)
                    {
                        size_t m = 0;
                        while (m + 4 <= rl)
                        {
                            const size_t ml = ((size_t) q[pos + 5 + m + 1] << 16) | ((size_t) q[pos + 5 + m + 2] << 8) |
                                              q[pos + 5 + m + 3];
                            ++messages;
                            m += 4 + ml;
                        }
                        require(m == rl, "merged record keeps whole handshake messages");
                    }
                    pos += 5 + rl;
                }
                require(pos == n, "no trailing partial record");
                require(rdptlsFeed(&c, o), "feed first flight");
            }
            if (v == TLS1_2_VERSION)
                require(records == 1 && messages >= 3, "TLS 1.2 server flight must be one record with several messages");
            else
                require(records >= 2, "TLS 1.3 flight keeps separate records");
        }
        for (int i = 0; i < 20; ++i)
        {
            rdptlsHandshake(&c);
            shuttle(&c, &s);
            rdptlsHandshake(&s);
            shuttle(&s, &c);
        }
        require(rdptlsHandshake(&c) == kRdpTlsHandshakeDone && rdptlsHandshake(&s) == kRdpTlsHandshakeDone,
                "handshake");
        shuttle(&s, &c);
        shuttle(&c, &s);

        const size_t sizes[] = {100, 5000, 16384, 1, 777};
        static uint8_t data[16384];
        memorySet(data, 0x5a, sizeof data);
        for (size_t i = 0; i < ARRAY_SIZE(sizes); ++i)
            require(rdptlsWriteRecord(&c, data, sizes[i]) == kRdpTlsWriteOk, "write record");
        /* All ciphertext fed in one burst: grouping must survive the burst. */
        shuttle(&c, &s);
        static uint8_t out[65536];
        for (size_t i = 0; i < ARRAY_SIZE(sizes); ++i)
        {
            size_t got = 0;
            require(rdptlsRead(&s, out, sizeof out, &got) == kRdpTlsReadData, "read data");
            require(got == sizes[i], "one SSL_read must return exactly one record");
        }
        size_t got = 0;
        require(rdptlsRead(&s, out, sizeof out, &got) == kRdpTlsReadIdle, "nothing left");
        rdptlsDestroy(&c);
        rdptlsDestroy(&s);
    }
    testWriteRetry(sctx, cctx);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    printf("rdp_records_test passed\n");
    return 0;
}
