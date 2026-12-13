#include "RtmpClient/interface.h"

#include "RtmpServer/interface.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "rtmp_tunnel.h"

static uint64_t now_us = UINT64_C(1000123000);

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return now_us;
}

static void setupFixture(est_fixture_t *f, node_t *metadata, bool server)
{
    *metadata = server ? nodeRtmpServerGet() : nodeRtmpClientGet();
    twfRequire(metadata->layer_group == kNodeLayer4 && metadata->can_have_prev && metadata->can_have_next &&
                   (metadata->flags & kNodeFlagBlocksSplice) != 0 && metadata->required_padding_left == 0,
               "RTMP metadata changed its layer, adjacency, splice or padding contract");
    metadata->node_settings_json = cJSON_CreateObject();
    if (! server)
        twfRequire(cJSON_AddStringToObject(metadata->node_settings_json, "tc-url", "rtmp://localhost/waterwall") !=
                       NULL,
                   "could not set tc-url");
    tunnel_t *node = metadata->createHandle(metadata);
    twfRequire(node != NULL, "could not construct the RTMP node");

    estFixtureSetup(f, node->tstate_size, node->lstate_size);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f->line), kAddressContextTransportTcp);
    tunnelDestroy(f->node);
    f->node                 = node;
    f->node->chain          = f->chain;
    f->chain->workers_count = 1;
    f->prev->chain_index    = 0;
    f->node->chain_index    = 1;
    f->next->chain_index    = 2;
    tunnelBind(f->prev, f->node);
    tunnelBind(f->node, f->next);
}

static void destroyFixture(est_fixture_t *f, node_t *metadata)
{
    twfRequireLineStateZeroed(f->line, f->node, "retired RTMP line retained state");
    twfRequire(wloopNTimers(f->env.loop) == 0, "RTMP line left a live timer");
    estFixtureDestroy(f);
    cJSON_Delete(metadata->node_settings_json);
    memoryFree(metadata->type);
}

static void ownerFinish(est_fixture_t *f, line_t *line)
{
    twfRequire(line == f->line, "owner attempted to finish a different RTMP line");
    tunnelNextUpStreamFinish(f->prev, line);
    twfRequire(lineIsAlive(line), "RTMP destroyed the borrowed line");
    lineDestroy(line);
}

static void nextFinish(est_fixture_t *f, line_t *line)
{
    twfRequire(line == f->line, "next attempted to finish a different RTMP line");
    tunnelPrevDownStreamFinish(f->next, line);
}

static void countClientWire(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    est_fixture_t *f      = estContext(t);
    const uint32_t length = sbufGetLength(buf);
    if (f->up_len == 0)
        twfRequire(length == 1537 && sbufGetRawPtr(buf)[0] == 3, "unexpected first carrier write");
    f->up_len += length;
    lineReuseBuffer(l, buf);
    if (f->on_up != NULL)
        f->on_up(f, l);
}

static unsigned resumes;

static void countResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++resumes;
}

static void checkSettings(node_t *node, bool valid, const char *input)
{
    tunnel_t *t = node->createHandle(node);
    twfRequire((t != NULL) == valid, input);
    if (t != NULL)
        tunnelDestroy(t);
    cJSON_Delete(node->node_settings_json);
    node->node_settings_json = NULL;
}

static void testClientUrls(void)
{
    static const struct
    {
        const char *url;
        bool        valid;
    } cases[]   = {{"rtmp://host/app", true},
                   {"rtmps://user:pass@[::1]:1935/live?token=a%20b", true},
                   {"rtmp://:1935/waterwall", false},
                   {"rtmp://user@/live", false},
                   {"rtmp://host?query/waterwall", false},
                   {"rtmp://host/#fragment", false},
                   {"rtmp://[::1/live", false},
                   {"rtmp://[name]/live", false},
                   {"rtmp://host:65536/live", false},
                   {"rtmp://host:port/live", false}};
    node_t node = nodeRtmpClientGet();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        node.node_settings_json = cJSON_CreateObject();
        twfRequire(cJSON_AddStringToObject(node.node_settings_json, "tc-url", cases[i].url) != NULL,
                   "could not set tc-url");
        checkSettings(&node, cases[i].valid, cases[i].url);
    }
    memoryFree(node.type);
}

static void testNumericSettings(void)
{
    /* Parsing the JSON directly distinguishes plain integers from decimal and exponent spellings. */
    static const struct
    {
        const char *json;
        bool        valid;
    } cases[] = {
        {"{\"peer-bandwidth-window\":65536,\"payload-block-size\":1,"
         "\"handshake-timeout-ms\":1,\"send-stall-timeout-ms\":1}",
         true},
        {"{\"peer-bandwidth-window\":4194304,\"payload-block-size\":65536,"
         "\"handshake-timeout-ms\":2147483647,\"send-stall-timeout-ms\":2147483647}",
         true},
        {"{\"peer-bandwidth-window\":65535}", false},
        {"{\"peer-bandwidth-window\":4194305}", false},
        {"{\"peer-bandwidth-window\":65536.0}", false},
        {"{\"peer-bandwidth-window\":1e6}", false},
        {"{\"peer-bandwidth-window\":\"262144\"}", false},
        {"{\"payload-block-size\":16384.0}", false},
        {"{\"payload-block-size\":65537}", false},
        {"{\"handshake-timeout-ms\":0}", false},
        {"{\"send-stall-timeout-ms\":2147483648}", false},
    };
    node_t node = nodeRtmpServerGet();
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    {
        node.node_settings_json = cJSON_Parse(cases[i].json);
        twfRequire(node.node_settings_json != NULL, cases[i].json);
        checkSettings(&node, cases[i].valid, cases[i].json);
    }
    memoryFree(node.type);
}

static void testPeerWindowDefaults(void)
{
    const uint32_t  saved_profile = RAM_PROFILE;
    node_t          node          = nodeRtmpServerGet();
    rtmp_settings_t settings      = {0};
    GSTATE.ram_profile            = kRamProfileS2Memory;
    twfRequire(rtmpReadCommonSettings(&node, &settings) && settings.peer_bandwidth_window == 1024 * 1024,
               "small profile did not select a 1 MiB window");
    GSTATE.ram_profile = kRamProfileM1Memory;
    twfRequire(rtmpReadCommonSettings(&node, &settings) && settings.peer_bandwidth_window == 2 * 1024 * 1024,
               "normal profile did not select a 2 MiB window");
    node.node_settings_json = cJSON_Parse("{\"peer-bandwidth-window\":262144}");
    twfRequire(rtmpReadCommonSettings(&node, &settings) && settings.peer_bandwidth_window == 256 * 1024,
               "explicit window did not override the profile");
    GSTATE.ram_profile = saved_profile;
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
}

static void clientInit(est_fixture_t *f, line_t *l)
{
    tunnelDownStreamEst(f->node, l);
    if (! lineIsAlive(l))
        return;
    tunnelDownStreamEst(f->node, l);
    twfRequire(f->est_count == 2 && f->up_len == 0, "Est was delayed during carrier Init");
    tunnelUpStreamPayload(f->node, l, estBytes(l, "tail", 4));
}

static void testClientStartupPressure(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.on_init          = clientInit;
    f.next->fnPayloadU = countClientWire;
    f.prev->fnPauseD   = estPause;
    f.prev->fnResumeD  = countResume;
    resumes            = 0;
    tunnelUpStreamInit(f.node, f.line);
    twfRequire(f.init_count == 1 && f.up_len == 1537 && f.est_count == 2, "client started carrier incorrectly");
    twfRequire(f.pause_count == 1 && resumes == 0, "retained startup bytes did not hold the application producer");
    twfRequire(wloopNTimers(f.env.loop) == 1, "client setup timer is missing");

    tunnelDownStreamPause(f.node, f.line);
    tunnelDownStreamPause(f.node, f.line);
    tunnelDownStreamResume(f.node, f.line);
    tunnelDownStreamEst(f.node, f.line);
    twfRequire(f.pause_count == 1 && resumes == 0, "carrier signals cleared the local hold");
    twfRequire(f.est_count == 3 && f.up_len == 1537 && wloopNTimers(f.env.loop) == 1,
               "repeated Est restarted RTMP startup");

    ownerFinish(&f, f.line);
    twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0 && resumes == 0 && f.up_len == 1537 &&
                   ! lineHasPeerWriteShutdown(f.line),
               "explicit Finish did not cancel the retained tail");
    destroyFixture(&f, &metadata);
}

static void testClientFinishFromEst(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.on_init          = clientInit;
    f.on_est           = ownerFinish;
    f.next->fnPayloadU = countClientWire;
    tunnelUpStreamInit(f.node, f.line);
    twfRequire(f.est_count == 1 && f.up_len == 0, "client resumed startup after its line closed from Est");
    twfRequire(f.up_finish_count == 1 && f.down_finish_count == 0, "Finish went back toward the owner");
    destroyFixture(&f, &metadata);
}

static void testClientFinishFromCarrierPayload(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.next->fnPayloadU = countClientWire;
    f.on_up            = nextFinish;
    tunnelUpStreamInit(f.node, f.line);
    twfRequire(f.init_count == 1 && f.up_len == 1537 && ! lineIsAlive(f.line),
               "borrowed session survived close from a carrier callback");
    twfRequire(f.up_finish_count == 0 && f.down_finish_count == 1, "Finish went back toward the carrier");
    destroyFixture(&f, &metadata);
}

static void testServerDelayedInit(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, true);
    tunnelUpStreamInit(f.node, f.line);
    const uint8_t fragment[] = {3, 0, 0};
    tunnelUpStreamPayload(f.node, f.line, estBytes(f.line, fragment, sizeof(fragment)));
    twfRequire(f.init_count == 0 && f.est_count == 0 && f.up_len == 0 && f.down_len == 0,
               "incomplete handshake admitted the backend");
    twfRequire(wloopNTimers(f.env.loop) == 1, "server setup timer is missing");
    ownerFinish(&f, f.line);
    twfRequire(f.up_finish_count == 0 && f.down_finish_count == 0, "Finish reached an unadmitted backend or owner");
    destroyFixture(&f, &metadata);
}

typedef struct rtmp_peer_fixture_s
{
    est_fixture_t   flow;
    rtmp_session_t *peer;
    unsigned        carrier_writes;
    bool            in_backend_init;
} rtmp_peer_fixture_t;

static const uint8_t backend_banner[] = {0, '@', 's', 'e', 't', 0xfe, 0xff};

static void capturePeerInput(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmp_peer_fixture_t *f = (rtmp_peer_fixture_t *) estContext(t);
    twfRequire(! f->in_backend_init, "server emitted acceptance or data inside backend Init");
    twfRequire(rtmpSessionQueueCarrier(f->peer, sbufGetRawPtr(buf), sbufGetLength(buf)),
               "could not queue wire output at the peer");
    ++f->carrier_writes;
    lineReuseBuffer(l, buf);
}

/* Run the peer and deliver its wire output to the node in the carrier direction. */
static void exchangeWithPeer(rtmp_peer_fixture_t *fixture, TunnelFlowRoutinePayload receive_wire)
{
    est_fixture_t *f = &fixture->flow;
    for (unsigned step = 0; step < 1024; ++step)
    {
        bool progress;
        twfRequire(rtmpSessionStep(fixture->peer, step, &progress), "peer rejected wire input");
        if (rtmpSessionPublishPending(fixture->peer))
            twfRequire(rtmpSessionAccept(fixture->peer), "server peer could not accept publication");
        uint8_t wire[RTMP_SESSION_WIRE_MAX];
        size_t  length;
        while ((length = rtmpSessionTakeWire(fixture->peer, wire, sizeof(wire), NULL)) != 0)
        {
            receive_wire(f->node, f->line, estBytes(f->line, wire, length));
            if (! lineIsAlive(f->line))
                return;
            progress = true;
        }
        if (wloopProcessEvents(f->env.loop, 0) > 0)
            progress = true;
        if (! lineIsAlive(f->line) || ! progress)
            return;
    }
    twfRequire(false, "RTMP peers did not finish exchanging wire output");
}

static void pauseAfterDecodedPayload(est_fixture_t *f, line_t *l)
{
    f->on_down = NULL;
    tunnelUpStreamPause(f->node, l);
}

static void startClient(rtmp_peer_fixture_t *fixture, node_t *metadata)
{
    est_fixture_t *f = &fixture->flow;
    setupFixture(f, metadata, false);
    fixture->peer            = rtmpSessionCreate(true, "waterwall", "tunnel", NULL, 1024, 256 * 1024);
    fixture->carrier_writes  = 0;
    fixture->in_backend_init = false;
    twfRequire(fixture->peer != NULL, "could not create server peer");
    f->next->fnPayloadU = capturePeerInput;
    f->next->fnResumeU  = countResume;
    resumes             = 0;
    tunnelUpStreamInit(f->node, f->line);
    tunnelDownStreamEst(f->node, f->line);
    exchangeWithPeer(fixture, tunnelDownStreamPayload);
    twfRequire(rtmpSessionIsActive(fixture->peer) && ! wloopNTimers(f->env.loop), "client did not reach active state");
}

static void testClientBatchesDefaultBlock(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    uint8_t        block[16 * 1024], decoded[sizeof(block)];
    for (size_t i = 0; i < sizeof(block); ++i)
        block[i] = (uint8_t) (i ^ (i >> 8));

    /* With an ordinary timestamp, the 16-byte AMF envelope, 12-byte first header and four
     * one-byte continuation headers all fit alongside the block in one carrier buffer. */
    const size_t   wire_size = sizeof(block) + 16 + 12 + 4;
    const unsigned before    = fixture.carrier_writes;
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, block, sizeof(block)));
    twfRequire(lineIsAlive(f->line) && fixture.carrier_writes == before + 1 &&
                   rtmpSessionPendingRx(fixture.peer) == wire_size,
               "default RTMP block did not reach the carrier in one handoff");
    exchangeWithPeer(&fixture, tunnelDownStreamPayload);
    twfRequire(lineIsAlive(f->line) && rtmpSessionTakePlain(fixture.peer, decoded, sizeof(decoded)) == sizeof(block) &&
                   memcmp(decoded, block, sizeof(block)) == 0 && rtmpSessionPeekPlain(fixture.peer) == 0,
               "batched RTMP chunks changed or duplicated application bytes");
    ownerFinish(f, f->line);
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static unsigned      replenish_remaining;
static bool          replenish_requests_stop;
static size_t        replenish_size;
static const uint8_t replenish_block[8000] = {0x36};

static void replenishOnResume(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    if (replenish_remaining == 0)
        return;
    --replenish_remaining;
    if (replenish_requests_stop)
    {
        replenish_requests_stop = false;
        twfRequire(wloopRequestQuiesce(f->env.loop), "could not request stop from the synchronous producer");
    }
    tunnelUpStreamPayload(f->node, l, estBytes(l, replenish_block, replenish_size));
}

static void testReplenishingProducerYields(void)
{
    enum
    {
        kComplete,
        kFinishPending,
        kStopPending
    };
    for (unsigned ending = kComplete; ending <= kStopPending; ++ending)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        startClient(&fixture, &metadata);
        est_fixture_t *f        = &fixture.flow;
        f->prev->fnResumeD      = replenishOnResume;
        replenish_size          = 1;
        replenish_remaining     = 256;
        replenish_requests_stop = ending == kStopPending;

        const uint8_t byte = 0x36;
        tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, &byte, 1));
        twfRequire(lineIsAlive(f->line) && replenish_remaining > 0 && replenish_remaining < 255,
                   "synchronous replenishment did not finish a bounded pump batch");
        const unsigned pending = replenish_remaining;
        if (ending == kComplete)
        {
            exchangeWithPeer(&fixture, tunnelDownStreamPayload);
            twfRequire(replenish_remaining == 0, "later turns did not resume the retained pump work");
            unsigned received = 0;
            uint8_t  decoded;
            while (rtmpSessionTakePlain(fixture.peer, &decoded, 1) != 0)
            {
                twfRequire(decoded == byte, "the resumed pump changed the producer's stream");
                ++received;
            }
            twfRequire(received == 257, "the resumed pump lost or duplicated submitted bytes");
            ownerFinish(f, f->line);
        }
        else if (ending == kFinishPending)
        {
            ownerFinish(f, f->line);
            discard wloopProcessEvents(f->env.loop, 0);
            twfRequire(replenish_remaining == pending, "Finish left a runnable pump continuation");
        }
        else
        {
            twfRequire(! wloopIsQuiescing(f->env.loop), "a stop request revoked the admitted pump batch");
            discard wloopProcessEvents(f->env.loop, 0);
            twfRequire(replenish_remaining == pending, "the next checkpoint admitted a requested-stop continuation");
            wloopQuiesceNormalWork(f->env.loop);
            ownerFinish(f, f->line);
        }
        rtmpSessionDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static void testClientApplicationPause(void)
{
    rtmp_peer_fixture_t fixture;
    est_fixture_t      *f = &fixture.flow;
    node_t              metadata;
    startClient(&fixture, &metadata);
    const uint8_t upload  = 0xfe;
    const uint8_t reply[] = {0x00, 0xff};
    tunnelUpStreamPause(f->node, f->line);
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, &upload, 1));
    for (size_t i = 0; i < sizeof(reply); ++i)
        twfRequire(rtmpSessionQueuePlain(fixture.peer, reply + i, 1), "could not queue in-flight peer replies");
    exchangeWithPeer(&fixture, tunnelDownStreamPayload);
    uint8_t received;
    twfRequire(rtmpSessionTakePlain(fixture.peer, &received, 1) == 1 && received == upload,
               "client failed to send application bytes with available credit");
    twfRequire(f->pause_count == 1 && resumes == 0 && f->down_len == 0,
               "a sendable upload released the carrier hold or delivered paused application bytes");

    f->on_down = pauseAfterDecodedPayload;
    tunnelUpStreamResume(f->node, f->line);
    twfRequire(f->down_len == 1 && f->down[0] == reply[0] && f->pause_count == 2 && resumes == 1,
               "client failed to honor application Pause from inside the first decoded payload");
    tunnelUpStreamResume(f->node, f->line);
    twfRequire(resumes == 2 && f->down_len == sizeof(reply) && memcmp(f->down, reply, sizeof(reply)) == 0,
               "client failed to release the remaining decoded bytes in order");
    ownerFinish(f, f->line);
    twfRequire(f->up_finish_count == 1 && f->down_finish_count == 0 && ! lineHasPeerWriteShutdown(f->line),
               "client application Finish must close only the carrier using its ordinary policy");
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void injectEmptyCarrierPayload(est_fixture_t *f, line_t *l)
{
    const uint8_t unused = 0;
    tunnelUpStreamPayload(f->node, l, estBytes(l, &unused, 0));
}

static void initSynchronousBackend(est_fixture_t *f, line_t *l)
{
    rtmp_peer_fixture_t *startup = (rtmp_peer_fixture_t *) f;
    startup->in_backend_init     = true;
    twfRequire(f->init_count == 1 && f->est_count == 0, "server entered backend twice or after transport Est");
    tunnelDownStreamEst(f->node, l);
    tunnelDownStreamEst(f->node, l);
    twfRequire(f->est_count == 2, "server did not promptly forward synchronous backend Est");
    twfRequire(f->pause_count == 0, "nested carrier input sent Pause before backend Init returned");
    tunnelDownStreamPayload(f->node, l, estBytes(l, backend_banner, sizeof(backend_banner)));
    startup->in_backend_init = false;
}

static void initServer(rtmp_peer_fixture_t *startup, node_t *metadata, est_inject_fn on_init)
{
    est_fixture_t *f = &startup->flow;
    setupFixture(f, metadata, true);
    startup->peer = rtmpSessionCreate(false, "waterwall", "tunnel", "rtmp://localhost/waterwall", 1024, 256 * 1024);
    startup->carrier_writes  = 0;
    startup->in_backend_init = false;
    twfRequire(startup->peer != NULL && rtmpSessionStart(startup->peer), "could not start the RTMP peer");
    f->prev->fnPayloadD = capturePeerInput;
    f->next->fnResumeU  = countResume;
    f->on_init          = on_init;
    f->on_est           = injectEmptyCarrierPayload;
    resumes             = 0;

    tunnelUpStreamInit(f->node, f->line);
    tunnelUpStreamPause(f->node, f->line);
    twfRequire(f->init_count == 0 && f->pause_count == 0, "startup pressure reached the backend before Init");
}

static void startServer(rtmp_peer_fixture_t *startup, node_t *metadata)
{
    est_fixture_t *f = &startup->flow;
    initServer(startup, metadata, initSynchronousBackend);
    exchangeWithPeer(startup, tunnelUpStreamPayload);
    uint8_t received[sizeof(backend_banner)];
    twfRequire(lineIsAlive(f->line) && rtmpSessionIsActive(startup->peer) &&
                   rtmpSessionTakePlain(startup->peer, received, sizeof(received)) == sizeof(received) &&
                   memoryCompare(received, backend_banner, sizeof(received)) == 0,
               "server did not transfer the exact backend Init banner after publication acceptance");
    twfRequire(f->pause_count == 1 && resumes == 0, "draining the local tail released the received carrier hold");
    twfRequire(wloopNTimers(f->env.loop) == 0, "active, drained server left a setup or send timer");
    tunnelUpStreamResume(f->node, f->line);
    twfRequire(resumes == 1, "clearing the received hold did not release the backend producer");
}

static void testServerSynchronousBackend(void)
{
    rtmp_peer_fixture_t startup;
    node_t              metadata;
    startServer(&startup, &metadata);
    est_fixture_t *f = &startup.flow;
    tunnelDownStreamFin(f->node, f->line);
    twfRequire(f->down_finish_count == 1 && f->up_finish_count == 0 && ! lineHasPeerWriteShutdown(f->line),
               "server application Finish must close only the carrier using its ordinary policy");
    rtmpSessionDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

static void testServerRequestBeforeBackendEst(void)
{
    static const uint8_t request[] = {0, 0x50, 0xff};
    rtmp_peer_fixture_t  fixture;
    node_t               metadata;
    est_fixture_t       *f = &fixture.flow;
    initServer(&fixture, &metadata, NULL);
    twfRequire(rtmpSessionQueuePlain(fixture.peer, request, sizeof(request)), "could not queue the early request");
    exchangeWithPeer(&fixture, tunnelUpStreamPayload);
    twfRequire(rtmpSessionIsActive(fixture.peer) && f->init_count == 1 && f->est_count == 0 &&
                   f->up_len == sizeof(request) && memcmp(f->up, request, sizeof(request)) == 0,
               "server did not deliver the first request without a backend Est");

    twfRequire(wloopNTimers(f->env.loop) == 0, "publication kept the setup timer while waiting for backend Est");
    now_us += UINT64_C(11000000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line), "server expired an active session without a backend Est");
    tunnelUpStreamResume(f->node, f->line);
    tunnelDownStreamPayload(f->node, f->line, estBytes(f->line, backend_banner, sizeof(backend_banner)));
    exchangeWithPeer(&fixture, tunnelUpStreamPayload);
    uint8_t reply[sizeof(backend_banner)];
    twfRequire(rtmpSessionTakePlain(fixture.peer, reply, sizeof(reply)) == sizeof(reply) &&
                   memcmp(reply, backend_banner, sizeof(reply)) == 0,
               "server waited for backend Est before sending its response");

    tunnelDownStreamEst(f->node, f->line);
    tunnelDownStreamEst(f->node, f->line);
    exchangeWithPeer(&fixture, tunnelUpStreamPayload);
    twfRequire(lineIsAlive(f->line) && f->est_count == 2 && f->init_count == 1 && f->up_len == sizeof(request) &&
                   rtmpSessionIsActive(fixture.peer) && wloopNTimers(f->env.loop) == 0,
               "late or repeated Est restarted the publication or lost a transport notification");
    ownerFinish(f, f->line);
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testServerFinishFromBackendInit(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    est_fixture_t      *f = &fixture.flow;
    initServer(&fixture, &metadata, nextFinish);
    exchangeWithPeer(&fixture, tunnelUpStreamPayload);

    bool progress;
    do
    {
        twfRequire(rtmpSessionStep(fixture.peer, 0, &progress), "peer rejected the final server output");
    } while (progress);
    twfRequire(! lineIsAlive(f->line) && ! rtmpSessionIsActive(fixture.peer) && f->init_count == 1 &&
                   f->up_finish_count == 0 && f->down_finish_count == 1,
               "server accepted a publication or reflected Finish after its backend closed during Init");
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testServerSendDeadline(void)
{
    rtmp_peer_fixture_t startup;
    node_t              metadata;
    startServer(&startup, &metadata);
    est_fixture_t       *f           = &startup.flow;
    static const uint8_t block[8192] = {0x80, 0xff};

    /* The capture peer owns incoming wire storage but now processes nothing.
     * Fill the advertised 256 KiB window, then leave an accepted local tail. */
    for (unsigned i = 0; i < 40; ++i)
    {
        tunnelDownStreamPayload(f->node, f->line, estBytes(f->line, block, sizeof(block)));
        twfRequire(lineIsAlive(f->line), "send credit or test queue failed before the stall");
    }
    twfRequire(f->pause_count == resumes + 1 && wloopNTimers(f->env.loop) == 1,
               "credit stall did not hold the producer and arm its deadline");

    now_us += UINT64_C(15000000);
    tunnelDownStreamEst(f->node, f->line);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line), "send deadline expired early");
    now_us += UINT64_C(15001000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! lineIsAlive(f->line) && ! lineHasPeerWriteShutdown(f->line) && f->up_finish_count == 1 &&
                   f->down_finish_count == 1,
               "stalled send did not cancel exactly once at the original deadline");
    rtmpSessionDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

static void testCarrierPressureAcrossReverseWrites(void)
{
    rtmp_peer_fixture_t startup;
    node_t              metadata;
    startServer(&startup, &metadata);
    est_fixture_t *f = &startup.flow;
    /* Count pressure towards the carrier independently of the backend's
     * own outgoing producer hold. */
    f->next->fnPauseU = f->next->fnResumeU = estFlow;
    f->prev->fnPauseD                      = estPause;
    f->prev->fnResumeD                     = countResume;
    f->pause_count = resumes = 0;
    tunnelDownStreamPause(f->node, f->line);
    static const uint8_t block[8192] = {0x42};
    tunnelDownStreamPayload(f->node, f->line, estBytes(f->line, block, 1));
    twfRequire(f->pause_count == 1 && resumes == 0, "sendable reverse byte reopened paused carrier");

    for (unsigned i = 0; i < 40; ++i)
        tunnelDownStreamPayload(f->node, f->line, estBytes(f->line, block, sizeof(block)));
    twfRequire(lineIsAlive(f->line) && f->pause_count == 1 && resumes == 1,
               "blocked encoded tail did not reopen the carrier once for credit");

    static const uint8_t held[] = "incoming";
    twfRequire(rtmpSessionQueuePlain(startup.peer, held, sizeof(held)), "could not queue peer data alongside ACKs");
    size_t received = 0;
    for (unsigned step = 0; step < 1024; ++step)
    {
        bool progress;
        twfRequire(rtmpSessionStep(startup.peer, step, &progress), "credit exchange failed");
        uint8_t wire[RTMP_SESSION_WIRE_MAX];
        size_t  n;
        while ((n = rtmpSessionTakeWire(startup.peer, wire, sizeof(wire), NULL)) != 0)
        {
            tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, wire, n));
            twfRequire(lineIsAlive(f->line), "server closed during credit exchange");
            progress = true;
        }
        uint8_t decoded[sizeof(block)];
        while ((n = rtmpSessionTakePlain(startup.peer, decoded, sizeof(decoded))) != 0)
        {
            twfRequire(n == (received == 0 ? 1 : sizeof(block)) && memcmp(decoded, block, n) == 0,
                       "reverse stream bytes changed");
            received += n;
            progress = true;
        }
        if (wloopProcessEvents(f->env.loop, 0) > 0)
            progress = true;
        if (! progress)
            break;
    }
    twfRequire(received == 1 + 40 * sizeof(block) && f->pause_count == 2 && resumes == 1,
               "credit recovery did not drain the tail and restore carrier pressure");
    twfRequire(f->up_len == 0, "credit reads sent data to the paused application");
    tunnelDownStreamResume(f->node, f->line);
    twfRequire(resumes == 2 && f->up_len == sizeof(held) && memcmp(f->up, held, sizeof(held)) == 0,
               "application Resume did not release buffered receive data");
    tunnelDownStreamFin(f->node, f->line);
    rtmpSessionDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

typedef enum
{
    kEofInSeparateRead,
    kEofWithFinalData,
    kPhysicalCarrierFinish,
} receive_close_t;

static const uint8_t decoded_tail[] = {0x80, 0x00, 0xff, 0x7f};
/* StreamEOF on the published message stream 1. */
static const uint8_t eof[] = {2, 0, 0, 0, 0, 0, 6, 4, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1};

static void finishAfterDecodedTail(tunnel_t *t, line_t *l)
{
    const est_fixture_t *f        = estContext(t);
    const bool           upstream = t == f->next;
    const size_t         length   = upstream ? f->up_len : f->down_len;
    const uint8_t       *bytes    = upstream ? f->up : f->down;
    twfRequire(l == f->line && lineIsAlive(l) && length == sizeof(decoded_tail) &&
                   memcmp(bytes, decoded_tail, length) == 0,
               "application received Finish before the ordered tail or on a different line");
    twfRequireLineStateZeroed(l, f->node, "RTMP retained session state at application Finish");
    estFinish(t, l);
}

static void checkReceiveClose(bool server, receive_close_t close, bool finish_during_delivery)
{
    rtmp_peer_fixture_t startup;
    node_t              metadata;
    if (server)
        startServer(&startup, &metadata);
    else
        startClient(&startup, &metadata);
    est_fixture_t           *f        = &startup.flow;
    TunnelFlowRoutinePayload receive  = server ? tunnelUpStreamPayload : tunnelDownStreamPayload;
    const size_t            *received = server ? &f->up_len : &f->down_len;
    const uint8_t           *bytes    = server ? f->up : f->down;
    if (server)
    {
        f->next->fnFinU = finishAfterDecodedTail;
        if (finish_during_delivery)
            f->on_up = nextFinish;
    }
    else
    {
        f->prev->fnFinD = finishAfterDecodedTail;
        if (finish_during_delivery)
            f->on_down = ownerFinish;
    }
    uint8_t wire[256];
    size_t  used = 0;
    for (size_t i = 0; i < sizeof(decoded_tail); i += 2)
    {
        bool progress, data;
        twfRequire(rtmpSessionQueuePlain(startup.peer, decoded_tail + i, 2) &&
                       rtmpSessionStep(startup.peer, 1, &progress) && progress,
                   "could not encode the final application messages");
        const size_t n = rtmpSessionTakeWire(startup.peer, wire + used, sizeof(wire) - used, &data);
        twfRequire(n && data, "expected an application data chunk");
        used += n;
    }

    if (close != kEofInSeparateRead)
    {
        if (server)
            tunnelDownStreamPause(f->node, f->line);
        else
            tunnelUpStreamPause(f->node, f->line);
    }
    if (close == kEofWithFinalData)
    {
        memcpy(wire + used, eof, sizeof(eof));
        used += sizeof(eof);
    }
    receive(f->node, f->line, estBytes(f->line, wire, used));
    if (close == kPhysicalCarrierFinish)
    {
        twfRequire(*received == 0, "data escaped the paused application before carrier Finish");
        if (server)
            ownerFinish(f, f->line);
        else
            nextFinish(f, f->line);
    }
    else if (close == kEofInSeparateRead)
    {
        twfRequire(*received == sizeof(decoded_tail), "application data was delayed until EOF");
        receive(f->node, f->line, estBytes(f->line, eof, sizeof(eof)));
    }
    const size_t   expected           = finish_during_delivery ? 2 : sizeof(decoded_tail);
    const unsigned application_finish = server ? f->up_finish_count : f->down_finish_count;
    const unsigned carrier_finish     = server ? f->down_finish_count : f->up_finish_count;
    twfRequire(*received == expected && memcmp(bytes, decoded_tail, expected) == 0,
               "decoded bytes lost, reordered, or delivered after the application closed");
    twfRequire(! lineIsAlive(f->line) && application_finish == (unsigned) ! finish_during_delivery &&
                   carrier_finish == (unsigned) (close != kPhysicalCarrierFinish),
               "terminal delivery lost or reflected Finish");
    rtmpSessionDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

static void rejectFinishedCarrierPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(l, buf);
    twfRequire(false, "terminal receive drain wrote to the finished carrier");
}

static void rejectFinishedCarrierPressure(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    twfRequire(false, "terminal receive drain changed pressure on the finished carrier");
}

static void replenishTerminalInput(est_fixture_t *f, line_t *l)
{
    const uint8_t byte = 0xff;
    /* Both directions are closed to producers before any final handoff. */
    tunnelUpStreamPayload(f->node, l, estBytes(l, &byte, 1));
    tunnelDownStreamPayload(f->node, l, estBytes(l, &byte, 1));
}

static size_t accepted_batch_bytes;

static void finishAfterAcceptedBatch(tunnel_t *t, line_t *l)
{
    const est_fixture_t *f      = estContext(t);
    const size_t         length = t == f->next ? f->up_len : f->down_len;
    twfRequire(length == accepted_batch_bytes, "application received Finish before the complete accepted batch");
    twfRequireLineStateZeroed(l, f->node, "RTMP retained session state at application Finish");
    estFinish(t, l);
}

typedef enum
{
    kReceiveLoopOpen,
    kReceiveLoopRequested,
    kReceiveLoopQuiesced
} receive_loop_phase_t;

static size_t encodeReceiveRecords(rtmp_session_t *peer, uint8_t *wire, size_t capacity, uint8_t *expected,
                                   size_t first, size_t count)
{
    size_t used = 0;
    for (size_t i = first; i < first + count; ++i)
    {
        expected[i] = (uint8_t) (i * 29 + 7);
        bool progress, data;
        twfRequire(rtmpSessionQueuePlain(peer, expected + i, 1) && rtmpSessionStep(peer, 1, &progress) && progress,
                   "could not encode the accepted receive batch");
        const size_t length = rtmpSessionTakeWire(peer, wire + used, capacity - used, &data);
        twfRequire(length != 0 && data, "expected a one-byte application record");
        used += length;
    }
    return used;
}

static void queueFinalRecord(est_fixture_t *f, line_t *l)
{
    rtmp_peer_fixture_t     *fixture = (rtmp_peer_fixture_t *) f;
    TunnelFlowRoutinePayload receive = f->on_up != NULL ? tunnelUpStreamPayload : tunnelDownStreamPayload;
    f->on_up = f->on_down = NULL;
    uint8_t      last, wire[64];
    const size_t n = encodeReceiveRecords(fixture->peer, wire, sizeof(wire) - sizeof(eof), &last, 0, 1);
    memcpy(wire + n, eof, sizeof(eof));
    receive(f->node, l, estBytes(l, wire, n + sizeof(eof)));
}

static void testPeerCloseAtPumpLimit(void)
{
    for (unsigned server = 0; server < 2; ++server)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        est_fixture_t      *f = &fixture.flow;
        if (server)
        {
            startServer(&fixture, &metadata);
            f->on_up = queueFinalRecord;
        }
        else
        {
            startClient(&fixture, &metadata);
            f->on_down = queueFinalRecord;
        }

        /* One parse and 62 deliveries leave the last pump step for the nested record and StreamEOF. */
        uint8_t      expected[63], wire[2048];
        const size_t n                   = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, 62);
        expected[62]                     = expected[0];
        TunnelFlowRoutinePayload receive = server ? tunnelUpStreamPayload : tunnelDownStreamPayload;
        receive(f->node, f->line, estBytes(f->line, wire, n));
        if (lineIsAlive(f->line))
        {
            /* A reverse write before a deferred close used to discard the final decoded record. */
            TunnelFlowRoutinePayload reverse = server ? tunnelDownStreamPayload : tunnelUpStreamPayload;
            reverse(f->node, f->line, estBytes(f->line, "x", 1));
        }
        twfRequire((server ? f->up_len : f->down_len) == sizeof(expected) &&
                       memcmp(server ? f->up : f->down, expected, sizeof(expected)) == 0,
                   "StreamEOF at the pump limit lost the final record");
        twfRequire(! lineIsAlive(f->line) && f->up_finish_count == 1 && f->down_finish_count == 1 &&
                       list_empty(&f->env.loop->deferred),
                   "StreamEOF left a deferred close or misdirected Finish");
        rtmpSessionDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static void checkCarrierFinishBeforeDeferredPump(bool server, bool finish_during_delivery, receive_loop_phase_t phase,
                                                 unsigned final_payloads)
{
    /* A ping at the end also requires a protocol reply while draining input. */
    static const uint8_t ping[] = {2, 0, 0, 0, 0, 0, 6, 4, 0, 0, 0, 0, 0, 6, 0x81, 0x11, 0x22, 0x33};
    rtmp_peer_fixture_t  fixture;
    node_t               metadata;
    if (server)
        startServer(&fixture, &metadata);
    else
        startClient(&fixture, &metadata);
    est_fixture_t           *f        = &fixture.flow;
    TunnelFlowRoutinePayload receive  = server ? tunnelUpStreamPayload : tunnelDownStreamPayload;
    const size_t            *received = server ? &f->up_len : &f->down_len;
    const uint8_t           *bytes    = server ? f->up : f->down;
    uint8_t                  expected[403], wire[12000];
    twfRequire(final_payloads <= 3, "too many final payloads for the receive fixture");
    accepted_batch_bytes = 400 + final_payloads;
    size_t used          = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, 400);
    twfRequire(used > 8192 && used + sizeof(ping) <= sizeof(wire),
               "terminal receive fixture must span multiple parser slices");
    memcpy(wire + used, ping, sizeof(ping));
    used += sizeof(ping);
    receive(f->node, f->line, estBytes(f->line, wire, used));
    twfRequire(lineIsAlive(f->line) && *received > 0 && *received < 400 && ! list_empty(&f->env.loop->deferred),
               "receive batch did not leave work for the deferred pump");
    if (phase != kReceiveLoopOpen)
        twfRequire(wloopRequestQuiesce(f->env.loop), "could not request receive-loop quiescence");
    if (phase == kReceiveLoopQuiesced)
        wloopQuiesceNormalWork(f->env.loop);
    twfRequire(wloopIsQuiescing(f->env.loop) == (phase == kReceiveLoopQuiesced) &&
                   list_empty(&f->env.loop->deferred) == (phase == kReceiveLoopQuiesced),
               "request or effective quiescence changed the wrong continuation state");
    for (unsigned i = 0; i < final_payloads; ++i)
    {
        used = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 400 + i, 1);
        receive(f->node, f->line, estBytes(f->line, wire, used));
        twfRequire(lineIsAlive(f->line) && f->up_finish_count == 0 && f->down_finish_count == 0,
                   "refused continuation closed the session before carrier Finish");
        twfRequire(list_empty(&f->env.loop->deferred) == (phase == kReceiveLoopQuiesced),
                   "final payload bypassed the effective continuation gate");
    }
    const size_t before_finish = *received;
    twfRequire(before_finish < accepted_batch_bytes, "final payloads did not retain a receive tail for carrier Finish");

    if (server)
    {
        f->next->fnFinU     = finishAfterAcceptedBatch;
        f->prev->fnPayloadD = rejectFinishedCarrierPayload;
        f->prev->fnPauseD = f->prev->fnResumeD = rejectFinishedCarrierPressure;
        f->on_up                               = finish_during_delivery ? nextFinish : replenishTerminalInput;
        ownerFinish(f, f->line);
    }
    else
    {
        f->prev->fnFinD     = finishAfterAcceptedBatch;
        f->next->fnPayloadU = rejectFinishedCarrierPayload;
        f->next->fnPauseU = f->next->fnResumeU = rejectFinishedCarrierPressure;
        f->on_down                             = finish_during_delivery ? ownerFinish : replenishTerminalInput;
        nextFinish(f, f->line);
    }
    const size_t expected_length = finish_during_delivery ? before_finish + 1 : accepted_batch_bytes;
    twfRequire(*received == expected_length && memcmp(bytes, expected, expected_length) == 0,
               "carrier Finish lost, reordered, replenished, or over-delivered accepted bytes");
    const unsigned application_finish = server ? f->up_finish_count : f->down_finish_count;
    const unsigned carrier_finish     = server ? f->down_finish_count : f->up_finish_count;
    twfRequire(! lineIsAlive(f->line) && application_finish == (unsigned) ! finish_during_delivery &&
                   carrier_finish == 0,
               "terminal receive drain lost or reflected Finish");
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(*received == expected_length, "carrier Finish left a runnable pump continuation");
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testCarrierFinishBeforeDeferredPump(void)
{
    checkCarrierFinishBeforeDeferredPump(false, false, kReceiveLoopOpen, 0);
    checkCarrierFinishBeforeDeferredPump(false, true, kReceiveLoopOpen, 0);
    checkCarrierFinishBeforeDeferredPump(true, false, kReceiveLoopOpen, 0);
    checkCarrierFinishBeforeDeferredPump(true, true, kReceiveLoopOpen, 0);
}

static void testFinalCarrierPayloadsDuringQuiescence(void)
{
    for (unsigned server = 0; server < 2; ++server)
    {
        for (receive_loop_phase_t phase = kReceiveLoopOpen; phase <= kReceiveLoopQuiesced; ++phase)
        {
            checkCarrierFinishBeforeDeferredPump(server != 0, false, phase, 1);
            checkCarrierFinishBeforeDeferredPump(server != 0, false, phase, 3);
        }
        checkCarrierFinishBeforeDeferredPump(server != 0, true, kReceiveLoopQuiesced, 3);
    }
}

static void sendReverseBlock(est_fixture_t *f)
{
    static const uint8_t block[32 * 1024] = {0x44};
    twfRequire(f->pause_count == resumes, "reverse producer submitted data while paused");
    tunnelDownStreamPayload(f->node, f->line, estBytes(f->line, block, sizeof(block)));
    twfRequire(lineIsAlive(f->line), "reverse credit prefill closed the line");
}

static void testSendDeadlineDuringReceive(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startServer(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    uint8_t        expected[400], wire[12000];
    const size_t   n = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, sizeof(expected));
    for (unsigned i = 0; i < 7; ++i)
        sendReverseBlock(f);

    /* Withhold ACKs. The eighth block exhausts credit while earlier input still needs several pump turns. */
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, wire, n));
    sendReverseBlock(f);
    for (unsigned i = 0; i < 5; ++i)
        discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && f->pause_count == resumes + 1 && f->up_len > 300 &&
                   f->up_len < sizeof(expected) && ! list_empty(&f->env.loop->deferred),
               "expected a blocked reverse send during receive work");
    now_us += UINT64_C(30001000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! lineIsAlive(f->line) && f->up_finish_count == 1 && f->down_finish_count == 1,
               "ongoing receive work postponed the send-stall deadline");
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void deliverPeerAck(rtmp_peer_fixture_t *fixture, TunnelFlowRoutinePayload receive)
{
    est_fixture_t *f = &fixture->flow;
    for (unsigned step = 0; step < 256; ++step)
    {
        bool progress, data;
        twfRequire(rtmpSessionStep(fixture->peer, step, &progress) && progress, "peer stalled before its first ACK");
        uint8_t ack[RTMP_SESSION_WIRE_MAX];
        size_t  length = rtmpSessionTakeWire(fixture->peer, ack, sizeof(ack), &data);
        if (length != 0)
        {
            /* The peer's first control chunk has a full header and RTMP message type 3 (Acknowledgement). */
            twfRequire(! data && length >= 8 && ack[7] == 3, "peer did not produce an ACK");
            receive(f->node, f->line, estBytes(f->line, ack, length));
            return;
        }
    }
    twfRequire(false, "peer did not acknowledge the reverse stream");
}

static void testCarrierPauseDuringRefill(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    tunnelUpStreamPause(f->node, f->line);
    /* Each block takes two steps (encode, send). On step 64 only the first
     * chunk of the final block fits the remaining 256 KiB peer credit. */
    f->prev->fnResumeD      = replenishOnResume;
    replenish_size          = sizeof(replenish_block);
    replenish_remaining     = 31;
    replenish_requests_stop = false;
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, replenish_block, replenish_size));
    twfRequire(lineIsAlive(f->line) && replenish_remaining == 0 && ! list_empty(&f->env.loop->deferred) &&
                   wloopNTimers(f->env.loop) == 1 && f->pause_count == 1 && resumes == 1,
               "carrier did not reopen for the missing ACK before yielding");

    /* The ACK covers the old tail and every refill. The consumer still needs carrier reads paused. */
    replenish_size      = 1;
    replenish_remaining = 100;
    deliverPeerAck(&fixture, tunnelDownStreamPayload);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && replenish_remaining > 0 && replenish_remaining < 100,
               "the application did not refill the recovering sender across pump turns");
    twfRequire(f->pause_count == 2 && resumes == 1, "fresh writes inherited the old tail's ACK read permission");
    ownerFinish(f, f->line);
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void checkQuiescedSendDeadline(bool refresh, bool expire)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startServer(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    uint8_t        expected[141], first[4096], next[2048], last[64];
    const size_t   first_len = encodeReceiveRecords(fixture.peer, first, sizeof(first), expected, 0, 100);
    const size_t   next_len  = encodeReceiveRecords(fixture.peer, next, sizeof(next), expected, 100, 40);
    const size_t   last_len  = encodeReceiveRecords(fixture.peer, last, sizeof(last), expected, 140, 1);

    /* Seven blocks fit the initial credit window. The eighth leaves an encoded tail.
     * Send it before the pump yields to exercise refresh, or after it yields to exercise first arm. */
    for (unsigned i = 0; i < 7; ++i)
        sendReverseBlock(f);
    if (refresh)
        sendReverseBlock(f);
    twfRequire(wloopNTimers(f->env.loop) == (unsigned) refresh && f->pause_count == resumes + (unsigned) refresh,
               "initial send deadline and producer hold disagree with available credit");

    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, first, first_len));
    twfRequire(f->up_len > 0 && f->up_len < 100 && ! list_empty(&f->env.loop->deferred),
               "the receive batch did not yield with retained records");
    if (refresh)
        deliverPeerAck(&fixture, tunnelUpStreamPayload);
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, next, next_len));
    if (! refresh)
    {
        tunnelDownStreamPause(f->node, f->line);
        sendReverseBlock(f);
        twfRequire(f->pause_count == resumes + 1 && wloopNTimers(f->env.loop) == 0,
                   "the pending pump did not retain the last reverse block before its first deadline");
    }

    wloopQuiesceNormalWork(f->env.loop);
    tunnelUpStreamPayload(f->node, f->line, estBytes(f->line, last, last_len));
    twfRequire(lineIsAlive(f->line) && f->up_finish_count == 0 && f->down_finish_count == 0 &&
                   wloopNTimers(f->env.loop) == 0,
               "send-deadline scheduling during quiescence closed the line or armed a timer");
    if (expire)
    {
        now_us += UINT64_C(30001000);
        tunnelDownStreamResume(f->node, f->line);
        twfRequire(! lineIsAlive(f->line) && f->up_finish_count == 1 && f->down_finish_count == 1,
                   "a synchronous pump ignored the elapsed send deadline");
    }
    else
    {
        accepted_batch_bytes = sizeof(expected);
        f->next->fnFinU      = finishAfterAcceptedBatch;
        ownerFinish(f, f->line);
        twfRequire(f->up_len == sizeof(expected) && memcmp(f->up, expected, sizeof(expected)) == 0 &&
                       f->up_finish_count == 1 && f->down_finish_count == 0,
                   "send-deadline scheduling lost received records or reflected carrier Finish");
    }
    rtmpSessionDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testQuiescedSendDeadline(void)
{
    checkQuiescedSendDeadline(false, false);
    checkQuiescedSendDeadline(true, false);
    checkQuiescedSendDeadline(false, true);
}

static void testDecodedTailBeforeClose(void)
{
    checkReceiveClose(true, kEofInSeparateRead, false);
    checkReceiveClose(true, kEofWithFinalData, false);
    checkReceiveClose(true, kEofWithFinalData, true);
    checkReceiveClose(true, kPhysicalCarrierFinish, false);
    checkReceiveClose(true, kPhysicalCarrierFinish, true);
    checkReceiveClose(false, kPhysicalCarrierFinish, false);
    checkReceiveClose(false, kPhysicalCarrierFinish, true);
}

int main(void)
{
    TEST_RUN_CASE(testClientUrls);
    TEST_RUN_CASE(testNumericSettings);
    TEST_RUN_CASE(testPeerWindowDefaults);
    TEST_RUN_CASE(testClientStartupPressure);
    TEST_RUN_CASE(testClientBatchesDefaultBlock);
    TEST_RUN_CASE(testReplenishingProducerYields);
    TEST_RUN_CASE(testClientApplicationPause);
    TEST_RUN_CASE(testClientFinishFromEst);
    TEST_RUN_CASE(testClientFinishFromCarrierPayload);
    TEST_RUN_CASE(testServerDelayedInit);
    TEST_RUN_CASE(testServerSynchronousBackend);
    TEST_RUN_CASE(testServerRequestBeforeBackendEst);
    TEST_RUN_CASE(testServerFinishFromBackendInit);
    TEST_RUN_CASE(testServerSendDeadline);
    TEST_RUN_CASE(testSendDeadlineDuringReceive);
    TEST_RUN_CASE(testCarrierPressureAcrossReverseWrites);
    TEST_RUN_CASE(testCarrierPauseDuringRefill);
    TEST_RUN_CASE(testDecodedTailBeforeClose);
    TEST_RUN_CASE(testPeerCloseAtPumpLimit);
    TEST_RUN_CASE(testCarrierFinishBeforeDeferredPump);
    TEST_RUN_CASE(testFinalCarrierPayloadsDuringQuiescence);
    TEST_RUN_CASE(testQuiescedSendDeadline);
    return 0;
}
