/*
 * Covers: RdpServer fallback backend-line lifecycle races.
 * Setup: real RdpServer in fallback mode with a fake backend branch that plays Windows in-process
 * (Connection Confirm, a TLS server presenting the SAME leaf, echo sink) and an in-process TLS client.
 * Cases: backend Finish mid-negotiation, frontend Finish mid-negotiation, backend Finish mid-bridge,
 * frontend Finish mid-bridge, backend late callbacks (Finish, payload, Pause) after intentional private
 * retirement, backend Finish nested in the frontend's Init, mid-negotiation worker stop.
 * Checks: exact Finish counts toward prev and the backend (never reflected, never doubled), the
 * private child unaffected by retired-backend callbacks, empty inventory and zero leaked lines.
 */
#include "wwapi.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "RdpServer/structure.h"
#include "wevent.h"
#include <openssl/x509.h>
#include <time.h>

#ifndef RDP_TEST_CASE_DIR
#error RDP_TEST_CASE_DIR is required
#endif

static tunnel_t *server, *prev, *next, *bk;
static line_t   *backend_line;
static unsigned  bk_inits, bk_finishes, bk_payloads;
static bool      bk_hold_cc, bk_stall_tls, bk_keep_ref = true;
static unsigned  prev_pauses, prev_resumes, bk_pauses, bk_resumes;
static bool      bk_raw;
static line_t   *held_backend;
static uint32_t  bk_app_bytes;
static rdp_tls_t btls_peer;
static bool      btls_peer_up, bk_dirty, bk_pumping;
static SSL_CTX  *bk_sctx;
static unsigned  bk_stage;
static uint8_t   bk_cr[kRdpConnectionConfirmSize];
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

static void bkPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++bk_pauses;
}

static void bkResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++bk_resumes;
}

static void previousPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++prev_pauses;
}

static void previousResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++prev_resumes;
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


static void bkSend(sbuf_t *b)
{
    rdpserverTunnelDownStreamPayload(server, backend_line, b);
}

static void bkFlush(void)
{
    sbuf_t *out;
    while (lineIsAlive(backend_line) && (out = rdptlsTakeOutput(&btls_peer)) != NULL)
        bkSend(out);
}

static void bkPump(void)
{
    if (bk_pumping)
    {
        bk_dirty = true;
        return;
    }
    bk_pumping = true;
    do
    {
        bk_dirty = false;
        rdp_tls_handshake_t hs = rdptlsHandshake(&btls_peer);
        bkFlush();
        require(hs != kRdpTlsHandshakeFailed, "backend mock handshake failed");
        if (hs == kRdpTlsHandshakeDone)
        {
            uint8_t tmp[4096];
            size_t  n = 0;
            while (rdptlsRead(&btls_peer, tmp, sizeof tmp, &n) == kRdpTlsReadData)
                bk_app_bytes += (uint32_t) n;
        }
    } while (bk_dirty && lineIsAlive(backend_line));
    bk_pumping = false;
}

static void bkInit(tunnel_t *t, line_t *l)
{
    discard t;
    backend_line = l;
    ++bk_inits;
    bk_stage = 0;
}

static void bkFinish(tunnel_t *t, line_t *l)
{
    discard t;
    /* The backend chain keeps its own reference to a line it was told to close (as a real connector
     * does until its teardown completes); late callbacks can therefore still reach the node. */
    if (bk_keep_ref)
    {
        lineRef(l);
        held_backend = l;
    }
    ++bk_finishes;
}

static void bkPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    ++bk_payloads;
    if (bk_stage == 0)
    {
        require(sbufGetLength(b) == kRdpConnectionConfirmSize, "backend CR size");
        memoryCopy(bk_cr, sbufGetRawPtr(b), sbufGetLength(b));
        lineReuseBuffer(l, b);
        bk_stage = 1;
        if (bk_hold_cc)
            return;
        uint8_t cc[kRdpConnectionConfirmSize];
        require(rdpBuildConnectionConfirmSelect(cc, bk_raw ? 1 : 2) == kRdpConnectionConfirmSize, "CC build");
        if (bk_raw)
        {
            buffer_pool_t *rpool = lineGetBufferPool(l);
            sbuf_t        *rout  = bufferpoolGetBestFit(rpool, sizeof cc, bufferpoolGetLargeBufferPadding(rpool));
            sbufSetLength(rout, sizeof cc);
            memoryCopy(sbufGetMutablePtr(rout), cc, sizeof cc);
            bkSend(rout);
            return;
        }
        require(rdptlsInit(&btls_peer, bk_sctx, lineGetBufferPool(l), true), "backend TLS init");
        btls_peer_up = true;
        buffer_pool_t *pool = lineGetBufferPool(l);
        sbuf_t        *out  = bufferpoolGetBestFit(pool, sizeof cc, bufferpoolGetLargeBufferPadding(pool));
        sbufSetLength(out, sizeof cc);
        memoryCopy(sbufGetMutablePtr(out), cc, sizeof cc);
        bkSend(out);
        return;
    }
    if (bk_raw)
    {
        lineReuseBuffer(l, b);
        return;
    }
    require(btls_peer_up, "backend TLS bytes before CC");
    if (bk_stall_tls)
    {
        lineReuseBuffer(l, b); /* backend handshake withheld: leaf never verified */
        return;
    }
    require(rdptlsFeed(&btls_peer, b), "backend feed");
    bkPump();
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
static void openSessionEx(tunnel_chain_t *chain, SSL_CTX *cctx, uint32_t key_id, int mode)
{
    bk_inits = bk_finishes = bk_payloads = 0;
    bk_app_bytes = 0;
    backend_line = NULL;
    btls_peer_up = false;
    bk_pumping = bk_dirty = false;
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
    if (mode == 4)
        return; /* Init only: no CR */

    rdpBuildConnectionRequest(cr, kRdpDefaultOffer);
    sendUp(cr, sizeof(cr));
    if (mode == 2)
        return; /* CR forwarded, backend answer withheld */
    require(prev_unit == 1, "no Connection Confirm");
    if (mode == 3)
        return; /* CC delivered, client TLS never starts */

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
    if (mode == 1)
        return; /* TLS legs complete, no private auth sent */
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

static void openSession(tunnel_chain_t *chain, SSL_CTX *cctx, uint32_t key_id)
{
    openSessionEx(chain, cctx, key_id, 0);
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

static uint64_t nowMs(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000U + (uint64_t) ts.tv_nsec / 1000000U;
}

/* Drives the worker loop so setup deadline timers can fire; stops early once `until` is true. */
static uint64_t runLoopMs(unsigned ms, const unsigned *until)
{
    const uint64_t start = nowMs();
    while (nowMs() - start < ms && (until == NULL || *until == 0))
        require(wloopProcessEvents(getWorkerLoop(0), 10) >= 0, "event progress");
    return nowMs() - start;
}

static void finishCase(tunnel_chain_t *chain, const char *what)
{
    if (held_backend != NULL)
    {
        lineUnref(held_backend);
        held_backend = NULL;
    }
    if (btls_peer_up)
    {
        rdptlsDestroy(&btls_peer);
        btls_peer_up = false;
    }
    if (client_tls_up)
        closeClientTls();
    cleanupClient();
    requireIdle(chain, what);
}

static void sendOrdinary(size_t length)
{
    uint8_t data[2000];
    memorySet(data, 0x41, sizeof data);
    require(length <= sizeof data, "ordinary size");
    require(rdptlsWrite(&ctls, data, length), "ordinary write");
    flushClientTls();
}

static void runCases(tunnel_chain_t *chain, SSL_CTX *cctx)
{
    /* 1. backend Finish while the Connection Confirm is still pending */
    bk_hold_cc = true;
    openSessionEx(chain, cctx, 7, 2);
    require(bk_inits == 1 && backend_line != NULL && bk_payloads == 1, "case 1 setup: exact CR forwarded");
    line_t *b = backend_line;
    rdpserverTunnelDownStreamFinish(server, b);
    require(! lineIsAlive(b), "case 1 backend alive after its own Finish");
    require(bk_finishes == 0, "case 1 Finish reflected to the backend");
    require(prev_finishes == 1 && next_finishes == 0 && child_inits == 0, "case 1 frontend must close, no child");
    rdpserverTunnelDownStreamFinish(server, b);
    require(prev_finishes == 1, "case 1 repeated backend Finish not inert");
    finishCase(chain, "case 1 leak");

    /* 2. frontend Finish while the Connection Confirm is still pending */
    openSessionEx(chain, cctx, 7, 2);
    b = backend_line;
    rdpserverTunnelUpStreamFinish(server, client);
    require(! lineIsAlive(b), "case 2 backend alive after frontend Finish");
    require(bk_finishes == 1 && prev_finishes == 0, "case 2 counts");
    rdpserverTunnelUpStreamFinish(server, client);
    require(bk_finishes == 1, "case 2 repeated frontend Finish not inert");
    finishCase(chain, "case 2 leak");

    /* 3-4. mid-bridge: ordinary (non-private) traffic selects the bridge */
    bk_hold_cc = false;
    openSessionEx(chain, cctx, 7, 1);
    sendOrdinary(300);
    require(bk_app_bytes == 300, "bridge did not replay the ordinary record to the backend");
    require(child_inits == 0 && prev_finishes == 0 && bk_finishes == 0, "case 3 setup");
    b = backend_line;
    rdpserverTunnelDownStreamFinish(server, b);
    require(! lineIsAlive(b) && bk_finishes == 0, "case 3 backend Finish reflected");
    require(prev_finishes == 1, "case 3 frontend must be settled exactly once");
    finishCase(chain, "case 3 leak");

    openSessionEx(chain, cctx, 7, 1);
    sendOrdinary(300);
    b = backend_line;
    rdpserverTunnelUpStreamFinish(server, client);
    require(! lineIsAlive(b) && bk_finishes == 1 && prev_finishes == 0, "case 4 counts");
    finishCase(chain, "case 4 leak");

    /* 5. late backend callbacks after intentional private retirement are inert. The backend chain keeps NO
     * reference here: RdpServer itself must keep the retired line's memory valid. */
    bk_keep_ref = false;
    openSession(chain, cctx, 7);
    require(child != NULL && child_inits == 1, "case 5 setup");
    b = backend_line;
    require(bk_finishes == 1, "retirement must finish the backend exactly once");
    const unsigned before_prev = prev_finishes, before_next = next_finishes;
    rdpserverTunnelDownStreamFinish(server, b);
    rdpserverTunnelDownStreamPause(server, b);
    rdpserverTunnelDownStreamResume(server, b);
    {
        buffer_pool_t *pool = lineGetBufferPool(client);
        sbuf_t        *late = bufferpoolGetBestFit(pool, 64, bufferpoolGetLargeBufferPadding(pool));
        sbufSetLength(late, 64);
        memorySet(sbufGetMutablePtr(late), 7, 64);
        rdpserverTunnelDownStreamPayload(server, b, late);
    }
    require(prev_finishes == before_prev && next_finishes == before_next, "late backend callbacks disturbed the private session");
    require(! lineIsAlive(b), "retired backend line must be dead");
    require(lineIsAlive(child), "private child died from retired backend callbacks");
    rdpserverTunnelUpStreamFinish(server, client);
    require(next_finishes == 1, "case 5 private child close");
    finishCase(chain, "case 5 leak");
    bk_keep_ref = true;

    /* 7. pre-commit pressure: pause raised at 75% of entries, hard bound enforced even though Pause is
     * advisory (this test keeps sending), never a route change: backend gets nothing. */
    ((rdpserver_tstate_t *) tunnelGetState(server))->limits.precommit_entries = 4;
    bk_hold_cc = false;
    bk_stall_tls = true;
    prev_pauses = prev_resumes = 0;
    openSessionEx(chain, cctx, 7, 1);
    require(prev_finishes == 0, "case 7 setup");
    for (int i = 0; i < 3; ++i)
        sendOrdinary(10);
    require(prev_pauses == 1 && prev_finishes == 0, "case 7 pause must be raised at 75% (3 of 4 entries)");
    for (int i = 0; i < 3 && prev_finishes == 0; ++i)
        sendOrdinary(10); /* a paused-but-misbehaving peer: the bound still closes */
    require(prev_finishes == 1, "case 7 hard bound did not close while paused");
    require(bk_app_bytes == 0, "case 7 early records were routed to the backend");
    bk_stall_tls = false;
    ((rdpserver_tstate_t *) tunnelGetState(server))->limits.precommit_entries = 128;
    finishCase(chain, "case 7 leak");

    /* 8. established aggregate charge: input that would exceed the session cap is refused BEFORE the BIO
     * accepts it and closes the session (never a route change). */
    openSessionEx(chain, cctx, 7, 1);
    sendOrdinary(300);
    require(bk_app_bytes == 300 && prev_finishes == 0, "case 8 setup: bridge established");
    ((rdpserver_tstate_t *) tunnelGetState(server))->limits.session_established_charge = 1024;
    sendOrdinary(1500);
    require(prev_finishes == 1, "case 8 established charge cap did not close the session");
    require(bk_app_bytes == 300, "case 8 refused input reached the backend");
    ((rdpserver_tstate_t *) tunnelGetState(server))->limits.session_established_charge = 32U * 1024U * 1024U;
    finishCase(chain, "case 8 leak");

    /* 9. setup deadlines as separate timers. Each stage deadline is short, all others long. */
    {
        rdp_limits_t *lim = &((rdpserver_tstate_t *) tunnelGetState(server))->limits;
        const rdp_limits_t saved = *lim;
        lim->opening_deadline_ms = lim->backend_connect_deadline_ms = lim->tls_handshake_deadline_ms = 20000;
        lim->classification_deadline_ms = 20000;
        lim->overall_deadline_ms = 300000;
        bk_hold_cc = false;
        bk_stall_tls = false;

        /* opening: Init but the CR never arrives */
        lim->opening_deadline_ms = 150;
        openSessionEx(chain, cctx, 7, 4);
        require(prev_finishes == 0, "opening: closed too early");
        uint64_t took = runLoopMs(2000, &prev_finishes);
        require(prev_finishes == 1 && took >= 100 && took < 1500, "opening deadline did not close the session");
        lim->opening_deadline_ms = 20000;
        finishCase(chain, "deadline opening leak");

        /* backend connect: CR forwarded, backend never answers */
        lim->backend_connect_deadline_ms = 150;
        bk_hold_cc = true;
        openSessionEx(chain, cctx, 7, 2);
        took = runLoopMs(2000, &prev_finishes);
        require(prev_finishes == 1 && bk_finishes == 1 && took >= 100 && took < 1500, "backend connect deadline");
        lim->backend_connect_deadline_ms = 20000;
        bk_hold_cc = false;
        finishCase(chain, "deadline connect leak");

        /* frontend TLS handshake: the client never starts TLS (backend leg would be fine) */
        lim->tls_handshake_deadline_ms = 150;
        openSessionEx(chain, cctx, 7, 3);
        took = runLoopMs(2000, &prev_finishes);
        require(prev_finishes == 1 && took >= 100 && took < 1500, "frontend handshake deadline");
        finishCase(chain, "deadline front hs leak");

        /* backend TLS handshake: the frontend leg completes, the backend peer stalls */
        bk_stall_tls = true;
        openSessionEx(chain, cctx, 7, 1);
        require(prev_finishes == 0, "backend handshake: closed too early");
        took = runLoopMs(2000, &prev_finishes);
        require(prev_finishes == 1 && took >= 50 && took < 1500, "backend handshake deadline");
        bk_stall_tls = false;
        lim->tls_handshake_deadline_ms = 20000;
        finishCase(chain, "deadline back hs leak");

        /* overall: never reset by progress. Records keep arriving while the backend stalls. */
        lim->overall_deadline_ms = 1000;
        bk_stall_tls = true;
        openSessionEx(chain, cctx, 7, 1);
        const uint64_t t0 = nowMs();
        while (prev_finishes == 0 && nowMs() - t0 < 3000)
        {
            sendOrdinary(10); /* progress */
            runLoopMs(60, &prev_finishes);
        }
        took = nowMs() - t0;
        require(prev_finishes == 1 && took >= 700 && took < 2500, "overall deadline was reset by progress or missing");
        bk_stall_tls = false;
        finishCase(chain, "deadline overall leak");
        *lim = saved;
    }

    /* 10. Pause/Resume forwarding. Pre-commit pressure is latched and combined per direction. */
    bk_hold_cc = false;
    bk_stall_tls = true; /* stays pre-commit: no route decided yet */
    prev_pauses = prev_resumes = bk_pauses = bk_resumes = 0;
    openSessionEx(chain, cctx, 7, 1);
    rdpserverTunnelUpStreamPause(server, client); /* frontend's prev paused: backend-read direction held */
    require(bk_pauses == 1 && prev_pauses == 0, "pre-commit frontend Pause not latched toward the backend");
    rdpserverTunnelDownStreamPause(server, backend_line); /* backend chain paused: frontend-read direction held */
    require(prev_pauses == 1, "pre-commit backend Pause not latched toward the frontend");
    rdpserverTunnelUpStreamResume(server, client);
    require(bk_resumes == 1 && prev_pauses == 1 && prev_resumes == 0, "Resume cleared more than its own component");
    rdpserverTunnelDownStreamResume(server, backend_line);
    require(prev_resumes == 1, "backend Resume not forwarded");
    bk_stall_tls = false;
    rdpserverTunnelUpStreamFinish(server, client);
    finishCase(chain, "case 10 leak");

    /* bridge: Pause/Resume keep forwarding both ways after the route is committed */
    openSessionEx(chain, cctx, 7, 1);
    sendOrdinary(300); /* commits the bridge */
    prev_pauses = prev_resumes = bk_pauses = bk_resumes = 0;
    rdpserverTunnelUpStreamPause(server, client);
    rdpserverTunnelDownStreamPause(server, backend_line);
    require(bk_pauses == 1 && prev_pauses == 1, "bridge Pause forwarding");
    rdpserverTunnelUpStreamResume(server, client);
    rdpserverTunnelDownStreamResume(server, backend_line);
    require(bk_resumes == 1 && prev_resumes == 1, "bridge Resume forwarding");
    rdpserverTunnelUpStreamFinish(server, client);
    finishCase(chain, "bridge pause leak");

    /* raw pass: no local TLS, only the pause plumbing */
    bk_raw = true;
    openSessionEx(chain, cctx, 7, 3);
    prev_pauses = prev_resumes = bk_pauses = bk_resumes = 0;
    rdpserverTunnelUpStreamPause(server, client);
    rdpserverTunnelDownStreamPause(server, backend_line);
    require(bk_pauses == 1 && prev_pauses == 1, "raw pass Pause forwarding");
    rdpserverTunnelUpStreamResume(server, client);
    rdpserverTunnelDownStreamResume(server, backend_line);
    require(bk_resumes == 1 && prev_resumes == 1, "raw pass Resume forwarding");
    bk_raw = false;
    rdpserverTunnelUpStreamFinish(server, client);
    finishCase(chain, "raw pause leak");

    /* 6. worker stop mid-negotiation closes the backend once */
    bk_hold_cc = true;
    openSessionEx(chain, cctx, 7, 2);
    b = backend_line;
    rdpserverWorkerStop(server, 0, NULL);
    require(! lineIsAlive(b) && bk_finishes == 1, "case 6 stop counts");
    rdpserverTunnelUpStreamFinish(server, client);
    require(bk_finishes == 1, "case 6 double Finish after stop");
    finishCase(chain, "case 6 leak");
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testCaseSet("rdp_server_fallback_race_test");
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
    {
        rdpserver_tstate_t *ts = tunnelGetState(server);
        bk                     = tunnelCreate(NULL, 0, 0);
        bk->fnInitU            = bkInit;
        bk->fnPayloadU         = bkPayload;
        bk->fnFinU             = bkFinish;
        bk->fnPauseU           = bkPause;
        bk->fnResumeU          = bkResume;
        ts->has_fallback       = true;
        ts->fallback_entry     = bk;
        ts->client_contexts    = memoryAllocateZero(sizeof(SSL_CTX *));
        ts->client_contexts[0] = SSL_CTX_new(TLS_client_method());
        require(ts->client_contexts[0] != NULL, "backend client ctx");
        SSL_CTX_set_verify(ts->client_contexts[0], SSL_VERIFY_NONE, NULL);
        X509    *leaf = SSL_CTX_get0_certificate(ts->ssl_contexts[0]);
        uint8_t *der  = NULL;
        const int dl  = i2d_X509(leaf, &der);
        require(dl > 0, "leaf der");
        ts->leaf_der        = memoryAllocate((size_t) dl);
        memoryCopy(ts->leaf_der, der, (size_t) dl);
        ts->leaf_der_length = (size_t) dl;
        OPENSSL_free(der);
        bk_sctx = SSL_CTX_new(TLS_server_method());
        require(SSL_CTX_use_certificate_chain_file(bk_sctx, RDP_TEST_CASE_DIR "/server.crt") == 1, "bk cert");
        require(SSL_CTX_use_PrivateKey_file(bk_sctx, RDP_TEST_CASE_DIR "/server.key", SSL_FILETYPE_PEM) == 1, "bk key");
    }
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, server);
    tunnelBind(server, next);
    prev->fnFinD     = previousFinish;
    prev->fnPayloadD = previousPayload;
    prev->fnEstD     = previousNoop;
    prev->fnPauseD   = previousPause;
    prev->fnResumeD  = previousResume;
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
    SSL_CTX_free(bk_sctx);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "final line leak");
    rdpserverTunnelDestroy(server, NULL);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    tunnelDestroy(bk);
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
    puts("rdp_server_fallback_race: passed");
    return 0;
}
