/*
 * Covers: RdpServer owned private-service child lifecycle.
 * Setup: real RdpServer with real OpenSSL, fake previous/next tunnels, a test TLS client driven
 * in-process through the real TPKT/X.224 prelude, TLS handshake and ClientAuth.
 * Cases: Finish from the child side and from the frontend side after establishment and nested
 * inside next's Init, wrong key (no child), pre-authorization Finish, worker stop with a live child.
 * Checks: exact Finish counts (no reflection, no double Finish), child logically dead before the
 * frontend continuation, ServerAccept preceding child Init, empty inventory and zero leaked lines.
 */
#include "wwapi.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "RdpServer/structure.h"
#include "wevent.h"

#ifndef RDP_TEST_CASE_DIR
#error RDP_TEST_CASE_DIR is required
#endif

static tunnel_t *server, *prev, *next;
static line_t   *client, *child;
static unsigned  child_inits, next_finishes, prev_finishes, prev_payloads, payloads_at_child_init;
static unsigned  child_payload_bytes;
static unsigned  init_action; /* 1: child Finish inside Init, 2: frontend Finish inside Init */
static rdp_tls_t ctls;
static bool      client_tls_up;
static uint8_t   cc_bytes[64];
static size_t    cc_length;
static unsigned  prev_unit; /* 0: expecting CC */
static uint8_t   cr[kRdpConnectionConfirmSize];
static const uint8_t kKey[32] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                                 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

static void previousFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == client, "Finish used a foreign line toward prev");
    ++prev_finishes;
    if (lineIsAlive(l))
        lineDestroy(l);
}

static void previousPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    require(l == client, "payload line identity");
    ++prev_payloads;
    if (prev_unit == 0)
    {
        require(sbufGetLength(b) == kRdpConnectionConfirmSize, "CC size");
        memoryCopy(cc_bytes, sbufGetRawPtr(b), sbufGetLength(b));
        cc_length = sbufGetLength(b);
        prev_unit = 1;
        lineReuseBuffer(l, b);
        return;
    }
    require(client_tls_up, "TLS bytes before the client TLS exists");
    require(rdptlsFeed(&ctls, b), "client TLS feed");
}

static void previousNoop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void childInit(tunnel_t *t, line_t *l)
{
    discard t;
    child = l;
    ++child_inits;
    payloads_at_child_init = prev_payloads;
    if (init_action == 1)
        rdpserverTunnelDownStreamFinish(server, l);
    else if (init_action == 2)
        rdpserverTunnelUpStreamFinish(server, client);
}

static void childFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == child, "wrong child finished");
    require(((rdpserver_lstate_t *) lineGetState(l, server))->tunnel == NULL, "next called out before child retirement");
    ++next_finishes;
}

static void childPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    child_payload_bytes += (unsigned) sbufGetLength(b);
    lineReuseBuffer(l, b);
}

static void sendUp(const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(client);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    rdpserverTunnelUpStreamPayload(server, client, buf);
}

static void flushClientTls(void)
{
    sbuf_t *out;
    while (lineIsAlive(client) && (out = rdptlsTakeOutput(&ctls)) != NULL)
    {
        buffer_pool_t *pool = lineGetBufferPool(client);
        discard pool;
        rdpserverTunnelUpStreamPayload(server, client, out);
    }
}

/* Runs the client side of the private opening. key_id 7 is authorized, anything else is not. */
static void openSession(tunnel_chain_t *chain, SSL_CTX *cctx, uint32_t key_id)
{
    discard chain;
    child_inits = next_finishes = prev_finishes = prev_payloads = payloads_at_child_init = 0;
    child_payload_bytes = 0;
    child               = NULL;
    prev_unit           = 0;
    client_tls_up       = false;
    client              = lineCreateForWorker(0, server->chain->line_pools, 0);
    lineRef(client); /* test observation reference */
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), IP_PROTO_TCP);
    rdpserverTunnelUpStreamInit(server, client);
    require(child == NULL && child_inits == 0, "next initialized before authorization");

    rdpBuildConnectionRequest(cr, kRdpDefaultOffer);
    sendUp(cr, sizeof(cr));
    require(prev_unit == 1, "no Connection Confirm");

    require(rdptlsInit(&ctls, cctx, lineGetBufferPool(client), false), "client TLS init");
    client_tls_up = true;
    for (int i = 0; i < 64; ++i)
    {
        rdp_tls_handshake_t hs = rdptlsHandshake(&ctls);
        flushClientTls();
        require(hs != kRdpTlsHandshakeFailed, "client handshake failed");
        if (hs == kRdpTlsHandshakeDone)
            break;
    }
    uint8_t exporter[kRdpExporterSize];
    require(rdptlsBinding(&ctls, exporter) == kRdpTlsBindingOk, "binding");
    rdp_digest_t p;
    require(rdpPreludeHash(&p, cr, sizeof(cr), cc_bytes, cc_length), "P");
    rdp_client_auth_params_t params = {.key_id = key_id, .max_frame_body = 16384, .padding_length = 0};
    memoryZero(params.nonce, sizeof(params.nonce));
    params.nonce[0] = 0x42;
    uint8_t envelope[kRdpEnvelopeMax];
    size_t  n = rdpClientAuthBuild(envelope, sizeof(envelope), &params, kKey, exporter, &p);
    require(n > 0, "ClientAuth build");
    require(rdptlsWrite(&ctls, envelope, n), "ClientAuth write");
    flushClientTls();
}

static void closeClientTls(void)
{
    rdptlsDestroy(&ctls);
    client_tls_up = false;
}

static void cleanupClient(void)
{
    if (lineIsAlive(client))
        lineDestroy(client);
    lineUnref(client);
    client = NULL;
}

static void requireIdle(tunnel_chain_t *chain, const char *what)
{
    rdpserver_tstate_t *ts = tunnelGetState(server);
    require(ts->workers[0].children == NULL, what);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, what);
}

static void runCases(tunnel_chain_t *chain, SSL_CTX *cctx)
{
    /* 1. child-side Finish after establishment */
    init_action = 0;
    openSession(chain, cctx, 7);
    require(child_inits == 1 && child != NULL, "authorized proof did not initialize next");
    require(payloads_at_child_init > 2, "ServerAccept did not precede child Init");
    line_t *c = child;
    rdpserverTunnelDownStreamFinish(server, c);
    require(! lineIsAlive(c), "child alive after its own Finish");
    require(next_finishes == 0, "Finish reflected to next");
    require(prev_finishes == 1, "frontend not finished exactly once");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 1 leak");

    /* 2. frontend Finish after establishment */
    openSession(chain, cctx, 7);
    require(child != NULL, "case 2 setup");
    c = child;
    rdpserverTunnelUpStreamFinish(server, client);
    require(! lineIsAlive(c), "child alive after frontend Finish");
    require(next_finishes == 1, "child must be finished exactly once");
    require(prev_finishes == 0, "Finish reflected to prev");
    rdpserverTunnelUpStreamFinish(server, client); /* repeated: must be inert */
    require(next_finishes == 1 && prev_finishes == 0, "repeated Finish was not inert");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 2 leak");

    /* 3. child Finish nested inside next Init */
    init_action = 1;
    openSession(chain, cctx, 7);
    require(child_inits == 1 && next_finishes == 0 && prev_finishes == 1, "case 3 counts");
    require(! lineIsAlive(child), "case 3 child alive");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 3 leak");

    /* 4. frontend Finish nested inside next Init */
    init_action = 2;
    openSession(chain, cctx, 7);
    require(child_inits == 1 && next_finishes == 1 && prev_finishes == 0, "case 4 counts");
    require(! lineIsAlive(child), "case 4 child alive");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 4 leak");
    init_action = 0;

    /* 5. unauthorized key id: silent close, no child */
    openSession(chain, cctx, 99);
    require(child_inits == 0 && child == NULL, "unauthorized proof initialized next");
    require(prev_finishes == 1 && next_finishes == 0, "case 5 counts");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 5 leak");

    /* 6. frontend Finish before authorization */
    client = lineCreateForWorker(0, server->chain->line_pools, 0);
    lineRef(client);
    prev_finishes = next_finishes = child_inits = 0;
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(client), IP_PROTO_TCP);
    rdpserverTunnelUpStreamInit(server, client);
    rdpserverTunnelUpStreamFinish(server, client);
    require(child_inits == 0 && next_finishes == 0 && prev_finishes == 0, "case 6 counts");
    cleanupClient();
    requireIdle(chain, "case 6 leak");

    /* 8. malformed private frame after ServerAccept: private session closes (never reaches any
     * backend; there is none in standalone and the unused backend is retired before commit). */
    openSession(chain, cctx, 7);
    require(child != NULL, "case 8 setup");
    c = child;
    uint8_t bad[kRdpFrameHeaderSize];
    rdpFrameWriteHeader(bad, 9 /* unknown frame type */, 0);
    require(rdptlsWrite(&ctls, bad, sizeof(bad)), "bad frame write");
    flushClientTls();
    require(! lineIsAlive(c), "case 8 child alive after a malformed frame");
    require(child_payload_bytes == 0, "case 8 malformed frame reached the private service");
    require(next_finishes == 1 && prev_finishes == 1, "case 8 close counts");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 8 leak");

    /* 7. worker stop with a live child: child closed once, frontend left to its owner */
    openSession(chain, cctx, 7);
    c = child;
    rdpserverWorkerStop(server, 0, NULL);
    require(! lineIsAlive(c) && next_finishes == 1 && prev_finishes == 0, "case 7 stop counts");
    require(((rdpserver_tstate_t *) tunnelGetState(server))->workers[0].children == NULL, "case 7 inventory");
    rdpserverTunnelUpStreamFinish(server, client);
    require(next_finishes == 1, "case 7 double Finish after stop");
    closeClientTls();
    cleanupClient();
    requireIdle(chain, "case 7 leak");
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testCaseSet("rdp_server_lifecycle_test");
    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;
    master_pool_t *large = masterpoolCreateWithCapacity(8), *small = masterpoolCreateWithCapacity(8);
    master_pool_t *medium = masterpoolCreateWithCapacity(8);
    master_pool_t *splice = masterpoolCreateWithCapacity(8);
    master_pool_t *ios    = masterpoolCreateWithCapacity(8);
    buffer_pool_t *pool   = bufferpoolCreate(large, medium, small, 4, 65536, MEDIUM_BUFFER_SIZE_RAM_HIGH, 4096,
                                           65536, 65536);
    bufferpoolUpdateAllocationPaddings(pool, 64, 64, 64, 64);
    threadsafe_generic_pool_t *io_pool =
        threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(ios, sizeof(wio_t), 8);
    GSTATE.shortcut_buffer_pools = &pool;
    GSTATE.shortcut_wios_pools   = &io_pool;
    wloop_t *loop                = wloopCreate(WLOOP_FLAG_AUTO_FREE, pool, 0);
    GSTATE.shortcut_loops        = &loop;
    worker_t worker              = {.wid = 0, .buffer_pool = pool, .wios_pool = io_pool, .loop = loop};
    GSTATE.workers               = &worker;
    testWorkerBindWID(0);

    node_t node = {.type               = (char *) "RdpServer",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse(
                       "{\"wire-profile\":\"dev-unvalidated-v1\","
                       "\"tls\":{\"certificate-file\":\"" RDP_TEST_CASE_DIR "/server.crt\","
                       "\"private-key-file\":\"" RDP_TEST_CASE_DIR "/server.key\"},"
                       "\"private-auth\":{\"keys-file\":\"" RDP_TEST_CASE_DIR "/keys.json\"}}")};
    server = rdpserverTunnelCreate(&node);
    require(server != NULL, "create RdpServer");
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, server);
    tunnelBind(server, next);
    prev->fnFinD     = previousFinish;
    prev->fnPayloadD = previousPayload;
    prev->fnEstD     = previousNoop;
    prev->fnPauseD   = previousNoop;
    prev->fnResumeD  = previousNoop;
    next->fnInitU    = childInit;
    next->fnPayloadU = childPayload;
    next->fnFinU     = childFinish;
    next->fnPauseU   = previousNoop;
    next->fnResumeU  = previousNoop;
    tunnel_chain_t *chain       = tunnelchainCreate(1);
    chain->masterpool_line_pool = masterpoolCreateWithCapacity(8);
    uint32_t item_size;
    require(tunnelchainTryComputeLineItemSize(server->lstate_size, &item_size), "item size");
    chain->line_pools[0] =
        genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(chain->masterpool_line_pool, item_size, 4);
    server->chain      = chain;
    prev->chain_index  = 0;
    server->chain_index = 1;
    next->chain_index  = 2;

    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    require(cctx != NULL, "client ctx");
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    runCases(chain, cctx);

    SSL_CTX_free(cctx);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "final line leak");
    rdpserverTunnelDestroy(server, NULL);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelchainDestroy(chain);
    cJSON_Delete(node.node_settings_json);
    wloopDestroy(&loop);
    testWorkerUnbindWID();
    threadsafegenericpoolDestroy(io_pool);
    bufferpoolDestroy(pool);
    masterpoolMakeEmpty(large);
    masterpoolMakeEmpty(small);
    masterpoolMakeEmpty(medium);
    masterpoolMakeEmpty(splice);
    masterpoolMakeEmpty(ios);
    masterpoolDestroy(large);
    masterpoolDestroy(small);
    masterpoolDestroy(medium);
    masterpoolDestroy(splice);
    masterpoolDestroy(ios);
    userTestRuntimeCleanup();
    puts("rdp_server_lifecycle: passed");
    return 0;
}
