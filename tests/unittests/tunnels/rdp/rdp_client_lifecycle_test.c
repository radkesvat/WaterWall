/*
 * Covers: RdpClient owned-carrier lifecycle.
 * Setup: real RdpClient (BoringSSL) between a fake application node and a fake carrier peer that
 * plays the RdpServer role in-process: Connection Confirm, a TLS server handshake, ClientAuth
 * verification and ServerAccept.
 * Cases: Finish from the application side and from the carrier side (each before the carrier is
 * established, after Est, mid-handshake and after ServerAccept), Finish nested inside next's Init,
 * repeated Finish, the pre-commit queue bound (held application bytes exceeding the limit close the
 * session), and worker stop.
 * Checks: exact Finish counts toward prev and next (never reflected), carrier logically dead before
 * the application-line Finish, held bytes released only after verified ServerAccept, zero leaked lines.
 */
#include "wwapi.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#include "RdpClient/structure.h"
#include "wevent.h"

#ifndef RDP_TEST_CASE_DIR
#error RDP_TEST_CASE_DIR is required
#endif

static tunnel_t *client_t, *prev, *next;
static line_t   *app, *carrier;
static unsigned  next_inits, next_finishes, prev_finishes, prev_ests;
static unsigned  init_action; /* 1: carrier Finish inside Init, 2: app Finish inside Init */
static bool      auto_est;    /* peer reports Est from inside Init */
static bool      peer_enabled;

/* ---- fake peer (RdpServer role) ---- */
static SSL_CTX  *sctx;
static rdp_tls_t stls;
static bool      peer_withhold, peer_auth_seen;
static bool      stls_up, peer_pumping, peer_dirty, peer_accepted;
static unsigned  peer_stage; /* 0 expecting CR, 1 TLS */
static uint8_t   peer_cr[kRdpConnectionConfirmSize], peer_cc[kRdpConnectionConfirmSize];
static uint8_t   peer_in[8192];
static size_t    peer_in_length;
static uint32_t  peer_app_bytes, peer_pad_frames, peer_pad_bytes, peer_data_frames;
static const uint8_t kKey[32] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                                 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                                 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

static void toClient(const uint8_t *data, size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(carrier);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), data, length);
    tunnelPrevDownStreamPayload(next, carrier, buf);
}

static void peerFlush(void)
{
    sbuf_t *out;
    while (carrier != NULL && lineIsAlive(carrier) && (out = rdptlsTakeOutput(&stls)) != NULL)
        tunnelPrevDownStreamPayload(next, carrier, out);
}

static void peerPump(void)
{
    if (peer_pumping)
    {
        peer_dirty = true;
        return;
    }
    peer_pumping = true;
    do
    {
        peer_dirty = false;
        if (! peer_accepted)
        {
            rdp_tls_handshake_t hs = rdptlsHandshake(&stls);
            peerFlush();
            require(hs != kRdpTlsHandshakeFailed, "peer handshake failed");
            if (hs != kRdpTlsHandshakeDone)
                continue;
        }
        uint8_t  tmp[4096];
        size_t   n = 0;
        rdp_tls_read_t rr;
        while ((rr = rdptlsRead(&stls, tmp, sizeof tmp, &n)) == kRdpTlsReadData)
        {
            if (peer_accepted)
            {
                peer_app_bytes += (uint32_t) n; /* frames from the client after ServerAccept */
                if (n >= kRdpFrameHeaderSize && tmp[0] == kRdpFramePad)
                {
                    ++peer_pad_frames; /* each frame is its own TLS record */
                    peer_pad_bytes += (uint32_t) n;
                }
                else if (n >= kRdpFrameHeaderSize && tmp[0] == kRdpFrameData)
                {
                    ++peer_data_frames;
                }
                continue;
            }
            require(peer_in_length + n <= sizeof peer_in, "ClientAuth too large");
            memoryCopy(peer_in + peer_in_length, tmp, n);
            peer_in_length += n;
            rdp_envelope_view_t view;
            rdp_envelope_result_t er = rdpEnvelopeRecognize(peer_in, peer_in_length, 1, &view);
            if (er == kRdpEnvelopeNeedMore)
                continue;
            require(er == kRdpEnvelopeCompleteCandidate, "ClientAuth envelope");
            rdp_client_auth_t ca;
            require(rdpClientAuthDecode(view.token, view.token_length, &ca), "ClientAuth decode");
            uint8_t exporter[kRdpExporterSize];
            require(rdptlsBinding(&stls, exporter) == kRdpTlsBindingOk, "peer binding");
            rdp_digest_t p, chash;
            require(rdpPreludeHash(&p, peer_cr, sizeof peer_cr, peer_cc, sizeof peer_cc), "P");
            require(rdpClientAuthVerify(peer_in, view.envelope_length, &ca, kKey, exporter, &p), "ClientAuth proof");
            require(rdpSha256(&chash, peer_in, view.envelope_length), "client hash");
            if (peer_withhold)
            {
                peer_auth_seen = true; /* verified ClientAuth, deliberately no ServerAccept */
                break;
            }
            rdp_server_accept_params_t sp = {.key_id = ca.key_id, .client_hash = chash,
                                             .selected_max_frame_body = ca.max_frame_body, .padding_length = 0};
            memoryZero(sp.nonce, sizeof sp.nonce);
            sp.nonce[0] = 0x24;
            uint8_t acc[kRdpEnvelopeMax];
            const size_t an = rdpServerAcceptBuild(acc, sizeof acc, &sp, kKey, exporter, &p);
            require(an > 0 && rdptlsWrite(&stls, acc, an), "ServerAccept build");
            peer_accepted = true;
            peerFlush();
            break;
        }
        peerFlush();
    } while (peer_dirty && carrier != NULL && lineIsAlive(carrier));
    peer_pumping = false;
}

static void nextInit(tunnel_t *t, line_t *l)
{
    discard t;
    carrier = l;
    ++next_inits;
    if (init_action == 1)
    {
        tunnelPrevDownStreamFinish(next, l);
        return;
    }
    if (auto_est)
        tunnelPrevDownStreamEst(next, l);
}

static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == carrier, "wrong carrier finished");
    require(((rdpclient_lstate_t *) lineGetState(l, client_t))->tunnel == NULL, "next called out before carrier retirement");
    ++next_finishes;
}

static void nextPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    require(l == carrier, "payload carrier identity");
    if (! peer_enabled)
    {
        lineReuseBuffer(l, b);
        return;
    }
    if (peer_stage == 0)
    {
        require(sbufGetLength(b) == kRdpConnectionConfirmSize, "CR size");
        memoryCopy(peer_cr, sbufGetRawPtr(b), sbufGetLength(b));
        lineReuseBuffer(l, b);
        require(rdpBuildConnectionConfirmSelect(peer_cc, 2) == kRdpConnectionConfirmSize, "CC build");
        /* TLS state before the CC leaves: the client answers synchronously. */
        require(rdptlsInit(&stls, sctx, lineGetBufferPool(l), true), "peer TLS init");
        stls_up    = true;
        peer_stage = 1;
        toClient(peer_cc, sizeof peer_cc);
        return;
    }
    require(rdptlsFeed(&stls, b), "peer feed");
    peerPump();
}

static void appFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(l == app, "Finish used a foreign line toward prev");
    ++prev_finishes;
    if (lineIsAlive(l))
        lineDestroy(l);
}

static void appEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++prev_ests;
}

static void appPayload(tunnel_t *t, line_t *l, sbuf_t *b)
{
    discard t;
    lineReuseBuffer(l, b);
}

static void noop(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void sendApp(size_t length)
{
    buffer_pool_t *pool = lineGetBufferPool(app);
    sbuf_t        *buf  = bufferpoolGetBestFit(pool, length, bufferpoolGetLargeBufferPadding(pool));
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 0x61, length);
    rdpclientTunnelUpStreamPayload(client_t, app, buf);
}

static void startSession(void)
{
    next_inits = next_finishes = prev_finishes = prev_ests = 0;
    carrier = NULL;
    peer_stage = 0;
    peer_accepted = false;
    peer_in_length = 0;
    peer_app_bytes = peer_pad_frames = peer_pad_bytes = peer_data_frames = 0;
    app = lineCreateForWorker(0, client_t->chain->line_pools, 0);
    lineRef(app);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(app), IP_PROTO_TCP);
    rdpclientTunnelUpStreamInit(client_t, app);
}

static void endSession(tunnel_chain_t *chain, const char *what)
{
    if (stls_up)
    {
        rdptlsDestroy(&stls);
        stls_up = false;
    }
    if (lineIsAlive(app))
        lineDestroy(app);
    lineUnref(app);
    app = NULL;
    rdpclient_tstate_t *ts = tunnelGetState(client_t);
    require(ts->workers[0].carriers == NULL, what);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, what);
}

static void runCases(tunnel_chain_t *chain)
{
    /* 1. app Finish after Est and CR, before the handshake completes */
    init_action = 0; auto_est = true; peer_enabled = false;
    startSession();
    require(next_inits == 1 && prev_ests == 1, "case 1 setup");
    line_t *c = carrier;
    rdpclientTunnelUpStreamFinish(client_t, app);
    require(! lineIsAlive(c), "case 1 carrier alive after app Finish");
    require(next_finishes == 1 && prev_finishes == 0, "case 1 counts (no reflection)");
    rdpclientTunnelUpStreamFinish(client_t, app);
    require(next_finishes == 1 && prev_finishes == 0, "case 1 repeated Finish not inert");
    endSession(chain, "case 1 leak");

    /* 2. carrier Finish from next after Est */
    startSession();
    c = carrier;
    rdpclientTunnelDownStreamFinish(client_t, c);
    require(! lineIsAlive(c), "case 2 carrier alive");
    require(prev_finishes == 1 && next_finishes == 0, "case 2 counts (carrier Finish not reflected)");
    rdpclientTunnelDownStreamFinish(client_t, c);
    require(prev_finishes == 1 && next_finishes == 0, "case 2 repeated carrier Finish not inert");
    endSession(chain, "case 2 leak");

    /* 3. carrier Finish nested inside next Init */
    init_action = 1;
    startSession();
    require(next_inits == 1 && prev_finishes == 1 && next_finishes == 0, "case 3 counts");
    endSession(chain, "case 3 leak");

    /* 4. pre-commit bound: held application bytes beyond the limit close the session */
    init_action = 0;
    startSession();
    c = carrier;
    for (int i = 0; i < 64 && lineIsAlive(app) && prev_finishes == 0; ++i)
        sendApp(1024);
    require(prev_finishes == 1 && next_finishes == 1 && ! lineIsAlive(c), "case 4 bound not enforced");
    endSession(chain, "case 4 leak");

    /* 5-7: full private handshake with the fake peer */
    peer_enabled = true;
    startSession();
    c = carrier;
    require(peer_accepted && peer_stage == 1, "case 5 handshake and ServerAccept did not complete");
    sendApp(100);
    require(peer_app_bytes > 0, "application bytes were not released after verified ServerAccept");
    rdpclientTunnelUpStreamFinish(client_t, app); /* app Finish after ServerAccept */
    require(! lineIsAlive(c) && next_finishes == 1 && prev_finishes == 0, "case 5 counts");
    endSession(chain, "case 5 leak");

    startSession();
    c = carrier;
    require(peer_accepted, "case 6 setup");
    rdpclientTunnelDownStreamFinish(client_t, c); /* carrier Finish after ServerAccept */
    require(! lineIsAlive(c) && prev_finishes == 1 && next_finishes == 0, "case 6 counts");
    endSession(chain, "case 6 leak");

    /* 7. ClientAuth verified but ServerAccept withheld: application bytes stay held (never reach the peer) */
    peer_withhold = true;
    peer_auth_seen = false;
    startSession();
    c = carrier;
    require(peer_auth_seen && ! peer_accepted, "case 7 setup");
    sendApp(100);
    require(peer_app_bytes == 0, "application bytes left the client before a verified ServerAccept");
    rdpclientTunnelUpStreamFinish(client_t, app);
    require(! lineIsAlive(c) && next_finishes == 1 && prev_finishes == 0, "case 7 counts");
    endSession(chain, "case 7 leak");
    peer_withhold = false;

    /* 8a. shaping observability: PAD frames counted at the peer. Off: none. On: bounded, FIFO after DATA. */
    {
        rdpclient_tstate_t *cts = tunnelGetState(client_t);
        startSession();
        sendApp(100);
        require(peer_data_frames == 1 && peer_pad_frames == 0 && peer_pad_bytes == 0, "shaping off must emit no PAD frames");
        rdpclientTunnelUpStreamFinish(client_t, app);
        endSession(chain, "shaping-off leak");

        cts->shaping = (rdp_shaping_t) {.enabled = true, .pad_frame_max = 200, .pad_percent = 100,
                                        .max_added_bytes = 1024U * 1024U};
        startSession();
        for (int i = 0; i < 5; ++i)
            sendApp(100);
        require(peer_data_frames == 5 && peer_pad_frames == 5, "shaping on: one PAD per DATA frame at 100%");
        require(peer_pad_bytes > 5 * kRdpFrameHeaderSize && peer_pad_bytes <= 5 * (kRdpFrameHeaderSize + 200),
                "PAD size outside the configured bound");
        /* congestion: the carrier is paused, optional cover is suppressed */
        const uint32_t before = peer_pad_frames;
        rdpclientTunnelDownStreamPause(client_t, carrier);
        sendApp(100);
        require(peer_pad_frames == before, "cover generated while congested");
        rdpclientTunnelDownStreamResume(client_t, carrier);
        rdpclientTunnelUpStreamFinish(client_t, app);
        endSession(chain, "shaping-on leak");

        /* cover budget: smaller than the smallest PAD frame, so none is ever emitted */
        cts->shaping.max_added_bytes = kRdpFrameHeaderSize;
        startSession();
        sendApp(100);
        require(peer_pad_frames == 0, "max-added-bytes budget exceeded");
        rdpclientTunnelUpStreamFinish(client_t, app);
        endSession(chain, "shaping-budget leak");
        cts->shaping = (rdp_shaping_t) {0};
    }

    /* 8b. aggregate session charge (reserved before storage/BIO grows): pre-auth then established */
    {
        rdpclient_tstate_t *cts = tunnelGetState(client_t);
        const uint32_t pre = cts->limits.session_preauth_charge, est = cts->limits.session_established_charge;
        peer_withhold = true;
        peer_auth_seen = false;
        cts->limits.session_preauth_charge = 3000;
        startSession();
        sendApp(3500); /* held pre-ServerAccept: would exceed the pre-auth aggregate */
        require(prev_finishes == 1 && next_finishes == 1, "pre-auth aggregate charge not enforced");
        endSession(chain, "charge preauth leak");
        peer_withhold = false;
        cts->limits.session_preauth_charge = pre;

        cts->limits.session_established_charge = 3000;
        startSession();
        require(peer_accepted, "charge case setup");
        sendApp(3500);
        require(prev_finishes == 1 && next_finishes == 1, "established aggregate charge not enforced");
        endSession(chain, "charge established leak");
        cts->limits.session_established_charge = est;
    }

    /* 8. worker stop with a live carrier: carrier closed once, application line left to its owner */
    startSession();
    c = carrier;
    rdpclientWorkerStop(client_t, 0, NULL);
    require(! lineIsAlive(c) && next_finishes == 1 && prev_finishes == 0, "case 8 stop counts");
    rdpclientTunnelUpStreamFinish(client_t, app);
    require(next_finishes == 1, "case 8 double Finish after stop");
    endSession(chain, "case 8 leak");
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testCaseSet("rdp_client_lifecycle_test");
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

    node_t node = {.type               = (char *) "RdpClient",
                   .next               = (char *) "out",
                   .hash_next          = 1,
                   .node_settings_json = cJSON_Parse(
                       "{\"wire-profile\":\"dev-unvalidated-v1\","
                       "\"server\":{\"pin-sha256\":\"15c46099f3cbfb98c71bb4257e423cfdcf181fb7edb4d65b1ec20b38642adaa5\","
                       "\"sni\":\"rdp.integration.test\"},"
                       "\"private-auth\":{\"key-id\":7,\"key-file\":\"" RDP_TEST_CASE_DIR "/client.key\"},"
                       "\"limits\":{\"precommit-bytes\":4096,\"precommit-charge\":65536}}")};
    client_t = rdpclientTunnelCreate(&node);
    require(client_t != NULL, "create RdpClient");
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    tunnelBind(prev, client_t);
    tunnelBind(client_t, next);
    prev->fnFinD     = appFinish;
    prev->fnEstD     = appEst;
    prev->fnPayloadD = appPayload;
    prev->fnPauseD   = noop;
    prev->fnResumeD  = noop;
    next->fnInitU    = nextInit;
    next->fnPayloadU = nextPayload;
    next->fnFinU     = nextFinish;
    next->fnPauseU   = noop;
    next->fnResumeU  = noop;
    tunnel_chain_t *chain       = tunnelchainCreate(1);
    chain->masterpool_line_pool = masterpoolCreateWithCapacity(8);
    uint32_t item_size;
    require(tunnelchainTryComputeLineItemSize(client_t->lstate_size, &item_size), "item size");
    chain->line_pools[0] =
        genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(chain->masterpool_line_pool, item_size, 4);
    client_t->chain      = chain;
    prev->chain_index    = 0;
    client_t->chain_index = 1;
    next->chain_index    = 2;

    sctx = SSL_CTX_new(TLS_server_method());
    require(sctx != NULL, "peer ctx");
    require(SSL_CTX_use_certificate_chain_file(sctx, RDP_TEST_CASE_DIR "/server.crt") == 1, "peer cert");
    require(SSL_CTX_use_PrivateKey_file(sctx, RDP_TEST_CASE_DIR "/server.key", SSL_FILETYPE_PEM) == 1, "peer key");

    runCases(chain);

    SSL_CTX_free(sctx);
    require(masterpoolGetCheckedOut(chain->masterpool_line_pool) == 0, "final line leak");
    rdpclientTunnelDestroy(client_t, NULL);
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
    puts("rdp_client_lifecycle: passed");
    return 0;
}
