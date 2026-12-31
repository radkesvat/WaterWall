#include "RtmpClient/interface.h"

#include "RtmpServer/interface.h"
#include "event/wloop_internal.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "fixtures/protocols/session_reader.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "rtmp_peer.h"
#include "rtmp_tunnel.h"

static uint64_t now_us = UINT64_C(1000123000);

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return now_us;
}

static bool refuse_timer;
wtimer_t   *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms);
wtimer_t   *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms)
{
    if (refuse_timer)
    {
        refuse_timer = false;
        return NULL;
    }
    return __real_wtimerAddDeadline(loop, cb, delay_ms);
}

static bool relay_carrier;

static void setupFixture(est_fixture_t *f, node_t *metadata, bool server)
{
    estFixtureBegin(f);
    *metadata = server ? nodeRtmpServerGet() : nodeRtmpClientGet();
    twfRequire(metadata->layer_group == kNodeLayer4 && metadata->layer_group_prev_node == kNodeLayer4Stream &&
                   metadata->layer_group_next_node == kNodeLayer4Stream &&
                   (metadata->flags & kNodeFlagBlocksSplice) != 0 && metadata->required_padding_left == 0,
               "RTMP metadata changed its layer, adjacency, splice or padding contract");
    metadata->node_settings_json = cJSON_CreateObject();
    if (! server)
        twfRequire(cJSON_AddStringToObject(metadata->node_settings_json, "tc-url", "rtmp://localhost/waterwall") !=
                       NULL,
                   "could not set tc-url");
    tunnel_t *node = metadata->createHandle(metadata);
    twfRequire(node != NULL, "could not construct the RTMP node");

    if (! relay_carrier)
    {
        estFixtureBindNode(f, node);
        return;
    }
    tunnel_t *wire = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
    twfRequire(server && wire, "could not create the relayed server carrier");
    estFixtureBindNodeFrom(f, node, wire);
    *(est_fixture_t **) tunnelGetState(wire) = f;
    wire->fnEstD                             = estEst;
    f->prev                                  = wire;
}

static void destroyFixture(est_fixture_t *f, node_t *metadata)
{
    twfRequireLineStateZeroed(f->line, f->node, "retired RTMP line retained state");
    twfRequire(twfComponentTimers(f->env.loop) == 0, "RTMP line left a live timer");
    estFixtureDestroy(f);
    cJSON_Delete(metadata->node_settings_json);
    memoryFree(metadata->type);
}

static void ownerFinish(est_fixture_t *f, line_t *line)
{
    twfRequire(line == f->line, "owner attempted to finish a different RTMP line");
    tunnelCloseFrom(f->prev, line);
    twfRequire(! lineCanStartWork(line, f->prev), "closed RTMP source still admitted work");
}

static void nextFinish(est_fixture_t *f, line_t *line)
{
    twfRequire(line == f->line, "next attempted to finish a different RTMP line");
    tunnelCloseFrom(f->next, line);
    twfRequire(! lineCanStartWork(line, f->next), "closed RTMP peer still admitted work");
}

static input_result_t countClientWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t        *buf    = inputTake(input);
    est_fixture_t *f      = estContext(t);
    const uint32_t length = sbufGetLength(buf);
    if (f->up_len == 0)
        twfRequire(length == 1537 && sbufGetRawPtr(buf)[0] == 3, "unexpected first carrier write");
    f->up_len += length;
    lineReuseBuffer(l, buf);
    if (f->on_up != NULL)
        f->on_up(f, l);
    return kInputReady;
}

static bool producerHeld(est_fixture_t *f, bool upstream)
{
    return tunnelConsumerPaused(upstream ? f->prev : f->next, f->line, upstream);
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
    tunnelPrevDownstreamEst(f->next, l);
    tunnelPrevDownstreamEst(f->next, l);
    twfRequire(f->est_count == 0 && f->up_len == 0, "reverse Est interrupted carrier Init");
    tunnelNextUpstreamPayload(f->prev, l, estBytes(l, "tail", 4));
}

static size_t startup_count;
static size_t startup_size;

static void fillStartup(est_fixture_t *f, line_t *l)
{
    for (size_t i = 0; i < startup_count; ++i)
    {
        sbuf_t *buf = sbufCreateWithPadding(startup_size, 0);
        sbufSetLength(buf, startup_size);
        memorySet(sbufGetMutablePtr(buf), 'a', startup_size);
        tunnelNextUpstreamPayload(f->prev, l, buf);
        twfRequire(lineCanStartWork(l, f->node) && lineRunnableEventCount(l) == i + 1,
                   "RTMP startup input bypassed the FIFO or closed the session during Init");
    }
    twfRequire(f->up_len == 0 && lineIsAlive(l), "RTMP started or retired inside carrier Init");
}

static void testClientStartupLimits(void)
{
    /* Neither the active plaintext arrival nor later parked writes may
     * consume the independent output budget needed by the handshake. */
    const struct
    {
        size_t count, bytes;
    } cases[] = {{1023, 1},
                 {1024, 1},
                 {1025, 1},
                 {1, 1024 * 1024 - 8192},
                 {1, 1024 * 1024 - 8191},
                 {1, kTunnelPayloadHandoffBytes}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        startup_count = cases[i].count;
        startup_size  = cases[i].bytes;
        est_fixture_t f;
        node_t        metadata;
        setupFixture(&f, &metadata, false);
        f.on_init          = fillStartup;
        f.next->fnPayloadU = countClientWire;
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(f.up_len == 1537, "queued startup bytes prevented the initial handshake");
        twfRequire(lineIsAlive(f.line) && tunnelInputHeld(f.node, f.line, true) &&
                       tunnelInputBytes(f.node, f.line, true) == startup_size &&
                       lineQueuedPayloadCount(f.line, true) == startup_count - 1 &&
                       ! tunnelDispatchHasRunnableEntries(f.line),
                   "startup input leaked past the retained first write");
        nextFinish(&f, f.line);
        twfRequire(! lineIsAlive(f.line) && ! lineQueuedPayloadCount(f.line, true) &&
                       ! tunnelInputHasItem(f.node, f.line, true),
                   "carrier loss left startup input in WW");
        destroyFixture(&f, &metadata);
    }
}

static void testClientStartupPressure(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.on_init          = clientInit;
    f.next->fnPayloadU = countClientWire;
    tunnelNextUpstreamInit(f.prev, f.line);
    twfRequire(f.init_count == 1 && f.up_len == 1537 && f.est_count == 2, "client started carrier incorrectly");
    twfRequire(producerHeld(&f, true), "retained startup bytes did not hold the application producer");
    twfRequire(twfComponentTimers(f.env.loop) == 1, "client setup timer is missing");

    tunnelHoldPressure(f.next, f.line, true);
    tunnelHoldPressure(f.next, f.line, true);
    tunnelReleaseUpstreamInput(f.next, f.line);
    tunnelPrevDownstreamEst(f.next, f.line);
    twfRequire(producerHeld(&f, true), "carrier signals cleared the local hold");
    twfRequire(f.est_count == 3 && f.up_len == 1537 && twfComponentTimers(f.env.loop) == 1,
               "repeated Est restarted RTMP startup");

    ownerFinish(&f, f.line);
    twfRequire(tunnelFinishIsDeferred(f.node, f.line) && ! f.up_finish_count && ! f.down_finish_count &&
                   f.up_len == 1537 && ! lineHasPeerWriteShutdown(f.line),
               "application Finish canceled the retained startup tail");
    now_us += UINT64_C(30001000);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.up_finish_count && ! f.down_finish_count,
               "setup timeout did not abort the deferred application close");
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
    tunnelNextUpstreamInit(f.prev, f.line);
    twfRequire(f.est_count == 1 && f.up_len == 1537,
               "the first client handshake was withheld for Est or repeated after close");
    twfRequire(tunnelFinishIsDeferred(f.node, f.line) && ! f.up_finish_count && ! f.down_finish_count,
               "Finish preceded the upload submitted in Init");
    nextFinish(&f, f.line);
    twfRequire(! lineIsAlive(f.line) && ! f.up_finish_count && ! f.down_finish_count, "crossed Finish was reflected");
    destroyFixture(&f, &metadata);
}

static void testSetupRefusal(void)
{
    for (unsigned server = 0; server < 2; ++server)
    {
        est_fixture_t f;
        node_t        metadata;
        setupFixture(&f, &metadata, server != 0);
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.line), IP_PROTO_UDP);
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.down_finish_count == 1,
                   "RTMP opened a stream on an incompatible application offer");
        destroyFixture(&f, &metadata);

        setupFixture(&f, &metadata, server != 0);
        refuse_timer = true;
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(! refuse_timer, "setup deadline fault did not run");
        twfRequire(! lineIsAlive(f.line) && f.init_count == 0 && f.down_finish_count == 1,
                   "setup timer refusal left an RTMP session or notified an unopened peer");
        destroyFixture(&f, &metadata);
    }

    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.on_init          = nextFinish;
    f.next->fnPayloadU = countClientWire;
    tunnelNextUpstreamInit(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.up_len == 0 && f.up_finish_count == 0 && f.down_finish_count == 1,
               "RTMP handshake or Finish reached a carrier that closed in Init");
    destroyFixture(&f, &metadata);
}

static void testClientFinishFromCarrierPayload(void)
{
    est_fixture_t f;
    node_t        metadata;
    setupFixture(&f, &metadata, false);
    f.next->fnPayloadU = countClientWire;
    f.on_up            = nextFinish;
    tunnelNextUpstreamInit(f.prev, f.line);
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
    tunnelNextUpstreamInit(f.prev, f.line);
    const uint8_t fragment[] = {3, 0, 0};
    tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, fragment, sizeof(fragment)));
    twfRequire(f.init_count == 0 && f.est_count == 0 && f.up_len == 0 && f.down_len == 0,
               "incomplete handshake admitted the backend");
    twfRequire(twfComponentTimers(f.env.loop) == 1, "server setup timer is missing");
    ownerFinish(&f, f.line);
    twfRequire(f.up_finish_count == 0 && f.down_finish_count == 0, "Finish reached an unadmitted backend or owner");
    destroyFixture(&f, &metadata);
}

typedef struct rtmp_peer_fixture_s
{
    est_fixture_t   flow;
    rtmp_test_peer_t *peer;
    unsigned        carrier_writes;
    bool            in_backend_init;
} rtmp_peer_fixture_t;

static const uint8_t backend_banner[] = {0, '@', 's', 'e', 't', 0xfe, 0xff};

static input_result_t capturePeerInput(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t              *buf = inputTake(input);
    rtmp_peer_fixture_t *f = (rtmp_peer_fixture_t *) estContext(t);
    twfRequire(! f->in_backend_init, "server emitted acceptance or data inside backend Init");
    twfRequire(sbufGetLength(buf) <= kTunnelPayloadHandoffBytes, "RTMP carrier batch exceeded the handoff limit");
    twfRequire(rtmpPeerQueueCarrier(f->peer, sbufGetRawPtr(buf), sbufGetLength(buf)),
               "could not queue wire output at the peer");
    ++f->carrier_writes;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

/* Run the peer and deliver its wire output to the node in the carrier direction. */
static void exchangeWithPeer(rtmp_peer_fixture_t *fixture, TunnelPayloadSender receive_wire)
{
    est_fixture_t *f = &fixture->flow;
    for (unsigned step = 0; step < 1024; ++step)
    {
        bool progress;
        twfRequire(rtmpPeerStep(fixture->peer, step, &progress), "peer rejected wire input");
        if (rtmpSessionPublishPending(fixture->peer->session))
            twfRequire(rtmpSessionAccept(fixture->peer->session), "server peer could not accept publication");
        uint8_t wire[RTMP_SESSION_WIRE_MAX];
        size_t  length;
        while ((length = rtmpSessionTakeWire(fixture->peer->session, wire, sizeof(wire), NULL)) != 0)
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
    tunnelHoldPressure(f->prev, l, false);
}

static void startClient(rtmp_peer_fixture_t *fixture, node_t *metadata)
{
    est_fixture_t *f = &fixture->flow;
    setupFixture(f, metadata, false);
    fixture->peer            = rtmpPeerCreate(true, "waterwall", "tunnel", NULL, 1024, 256 * 1024);
    fixture->carrier_writes  = 0;
    fixture->in_backend_init = false;
    twfRequire(fixture->peer != NULL, "could not create server peer");
    f->next->fnPayloadU = capturePeerInput;
    tunnelNextUpstreamInit(f->prev, f->line);
    tunnelPrevDownstreamEst(f->next, f->line);
    exchangeWithPeer(fixture, tunnelDownstreamPayload);
    twfRequire(rtmpSessionIsActive(fixture->peer->session) && ! twfComponentTimers(f->env.loop),
               "client did not reach active state");
}

static void testDeferredStartup(void)
{
    rtmp_peer_fixture_t fixture = {0};
    est_fixture_t      *f       = &fixture.flow;
    node_t              metadata;
    setupFixture(f, &metadata, false);
    fixture.peer = rtmpPeerCreate(true, "waterwall", "tunnel", NULL, 1024, 256 * 1024);
    twfRequire(fixture.peer != NULL, "could not create server peer");
    f->next->fnPayloadU = capturePeerInput;
    tunnelNextUpstreamInit(f->prev, f->line);
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "first", 5));
    ownerFinish(f, f->line);
    twfRequire(tunnelFinishIsDeferred(f->node, f->line) && ! f->up_finish_count,
               "application closed the wire before its publication");
    exchangeWithPeer(&fixture, tunnelDownstreamPayload);
    bool progress;
    do
    {
        twfRequire(rtmpPeerStep(fixture.peer, 1, &progress), "peer rejected a final startup write");
    } while (progress);
    uint8_t bytes[5];
    twfRequire(! lineIsAlive(f->line) && f->up_finish_count == 1 && ! f->down_finish_count &&
                   rtmpSessionTakePlain(fixture.peer->session, bytes, sizeof(bytes)) == sizeof(bytes) &&
                   memcmp(bytes, "first", sizeof(bytes)) == 0,
               "a deferred startup lost its upload");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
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
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, block, sizeof(block)));
    twfRequire(lineIsAlive(f->line) && fixture.carrier_writes == before + 1 &&
                   rtmpPeerPendingRx(fixture.peer) == wire_size,
               "default RTMP block did not reach the carrier in one handoff");
    exchangeWithPeer(&fixture, tunnelDownstreamPayload);
    twfRequire(lineIsAlive(f->line) &&
                   rtmpSessionTakePlain(fixture.peer->session, decoded, sizeof(decoded)) == sizeof(block) &&
                   memcmp(decoded, block, sizeof(block)) == 0 && rtmpSessionPeekPlain(fixture.peer->session) == 0,
               "batched RTMP chunks changed or duplicated application bytes");
    ownerFinish(f, f->line);
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static input_result_t pauseOnLastWireWrite(tunnel_t *t, line_t *l, input_t *input)
{
    capturePeerInput(t, l, input);
    tunnelHoldPressure(t, l, t != estContext(t)->prev);
    return kInputReady;
}

static void testLastWireWritePressure(void)
{
    for (unsigned early = 0; early < 2; ++early)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        startClient(&fixture, &metadata);
        est_fixture_t *f    = &fixture.flow;
        f->next->fnPayloadU = pauseOnLastWireWrite;
        tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "last", 4));
        twfRequire(producerHeld(f, true), "last RTMP chunk transiently resumed the producer");
        if (early)
            tunnelReleaseUpstreamInput(f->next, f->line);
        twfRequire(producerHeld(f, true), "carrier cleared the local feedback hold");
        discard wloopProcessEvents(f->env.loop, 0);
        twfRequire(producerHeld(f, true) == ! early,
                   "feedback turn cleared a live carrier hold or stranded the producer");
        if (! early)
            tunnelReleaseUpstreamInput(f->next, f->line);
        exchangeWithPeer(&fixture, tunnelDownstreamPayload);
        uint8_t bytes[4];
        twfRequire(! producerHeld(f, true) &&
                       rtmpSessionTakePlain(fixture.peer->session, bytes, sizeof(bytes)) == sizeof(bytes) &&
                       memcmp(bytes, "last", sizeof(bytes)) == 0,
                   "RTMP did not release its last write exactly once");
        ownerFinish(f, f->line);
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static void startServer(rtmp_peer_fixture_t *startup, node_t *metadata);

static twf_payload_gate_t wire_gate, reply_gate;

typedef struct
{
    est_fixture_t *fixture;
    bool           server;
    const char    *byte;
} pending_write_t;

static void submitApplicationByte(void *userdata)
{
    const pending_write_t *write = userdata;
    est_fixture_t         *f     = write->fixture;
    sbuf_t                *byte  = estBytes(f->line, write->byte, 1);
    if (write->server)
        tunnelPrevDownstreamPayload(f->next, f->line, byte);
    else
        tunnelNextUpstreamPayload(f->prev, f->line, byte);
}

static void parkApplicationByte(est_fixture_t *f, bool server, const char *byte)
{
    pending_write_t write = {f, server, byte};
    twfSubmitWhileBusy(&wire_gate, server ? f->prev : f->next, f->line, ! server, submitApplicationByte, &write);
}

static void testBlockedWire(void)
{
    for (unsigned server = 0; server < 2; ++server)
        for (unsigned finish = 0; finish < 2; ++finish)
        {
            rtmp_peer_fixture_t fixture;
            node_t              metadata;
            (server ? startServer : startClient)(&fixture, &metadata);
            est_fixture_t           *f           = &fixture.flow;
            tunnel_t                *wire        = server ? f->prev : f->next;
            tunnel_t                *application = server ? f->next : f->prev;
            TunnelPayloadSender      send        = server ? tunnelPrevDownstreamPayload : tunnelNextUpstreamPayload;
            TunnelPayloadSender      receive     = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
            const unsigned before    = fixture.carrier_writes;
            parkApplicationByte(f, server, "a");
            discard wloopProcessEvents(f->env.loop, 0);
            twfRequire(producerHeld(f, ! server) && fixture.carrier_writes == before &&
                           tunnelPayloadPending(f->line, ! server) && ! tunnelDispatchHasRunnableEntries(f->line),
                       "RTMP released the producer with its last wire chunk parked");
            send(application, f->line, estBytes(f->line, "b", 1));
            twfRequire(tunnelReceiverPayloadPending(f->node, f->line, ! server) &&
                           tunnelReceiverPayloadPending(wire, f->line, ! server),
                       "both serial gates must own a payload");
            const uint8_t reply = 7;
            twfRequire(rtmpPeerQueuePlain(fixture.peer, &reply, 1), "could not queue a peer reply");
            exchangeWithPeer(&fixture, receive);
            twfRequire((server ? f->up_len == 1 && f->up[0] == reply : f->down_len == 1 && f->down[0] == reply) &&
                           producerHeld(f, ! server) && list_empty(&f->env.loop->deferred),
                       "a blocked wire handoff polled or stopped reverse traffic");
            if (finish)
            {
                (server ? ownerFinish : nextFinish)(f, f->line);
                twfRequire(! lineIsAlive(f->line) && ! lineCanStartWork(f->line, f->prev),
                           "carrier loss revived a blocked producer");
            }
            else
            {
                if (server)
                    wire->fnPayloadD = pauseOnLastWireWrite;
                else
                    wire->fnPayloadU = pauseOnLastWireWrite;
                twfReleasePayload(&wire_gate);
                exchangeWithPeer(&fixture, receive);
                twfRequire(producerHeld(f, ! server) && fixture.carrier_writes == before + 1,
                           "wire backlog overtook the first chunk's Pause");
                if (server)
                    wire->fnPayloadD = capturePeerInput;
                else
                    wire->fnPayloadU = capturePeerInput;
                (server ? tunnelReleaseDownstreamInput : tunnelReleaseUpstreamInput)(wire, f->line);
                exchangeWithPeer(&fixture, receive);
                uint8_t a, b;
                twfRequire(! producerHeld(f, ! server) && fixture.carrier_writes == before + 2 &&
                               rtmpSessionTakePlain(fixture.peer->session, &a, 1) == 1 && a == 'a' &&
                               rtmpSessionTakePlain(fixture.peer->session, &b, 1) == 1 && b == 'b',
                           "unblocking lost, duplicated or reordered RTMP writes");
                (server ? nextFinish : ownerFinish)(f, f->line);
            }
            rtmpPeerDestroy(fixture.peer);
            destroyFixture(f, &metadata);
        }
}

static void testApplicationFinishBeforePump(void)
{
    for (unsigned blocked = 0; blocked < 3; ++blocked)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        startClient(&fixture, &metadata);
        est_fixture_t *f = &fixture.flow;
        tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "a", 1));
        if (blocked == 1)
            tunnelHoldPressure(f->next, f->line, true);
        if (blocked == 2)
            twfParkPayload(&wire_gate, f->next, f->line, true);
        tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "b", 1));
        twfRequire(! list_empty(&f->env.loop->deferred), "fixture lost the final RTMP replay turn");
        twfRequire(tunnelReceiverPayloadPending(f->node, f->line, true),
                   "a second upload entered before feedback from the first");
        ownerFinish(f, f->line);
        discard wloopProcessEvents(f->env.loop, 0);
        if (blocked)
        {
            twfRequire(lineIsAlive(f->line) && ! f->up_finish_count, "Finish passed a paused or blocked wire write");
            if (blocked == 1)
                tunnelReleaseUpstreamInput(f->next, f->line);
            else
                twfReleasePayload(&wire_gate);
        }
        for (unsigned turn = 0; turn < 4 && lineIsAlive(f->line); ++turn)
            discard wloopProcessEvents(f->env.loop, 0);
        bool progress;
        do
        {
            twfRequire(rtmpPeerStep(fixture.peer, 1, &progress), "peer rejected final carrier data");
        } while (progress);
        uint8_t byte;
        twfRequire(rtmpSessionTakePlain(fixture.peer->session, &byte, 1) == 1 && byte == 'a',
                   "application Finish lost an earlier carrier write");
        twfRequire(rtmpSessionTakePlain(fixture.peer->session, &byte, 1) == 1 && byte == 'b',
                   "application Finish overtook a ready RTMP record");
        twfRequire(rtmpSessionPeekPlain(fixture.peer->session) == 0 && ! lineIsAlive(f->line) &&
                       ! lineCanStartWork(f->line, f->prev) && f->up_finish_count == 1 && f->down_finish_count == 0 &&
                       list_empty(&f->env.loop->deferred),
                   "application Finish kept blocked work or resumed a retired source");
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static unsigned      replenish_remaining;
static bool          replenish_requests_stop;
static size_t        replenish_size;
static const uint8_t replenish_block[8000] = {0x36};

static twf_session_reader_t refilling_reader;

static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    twfCheckReader(&refilling_reader, owner, line);
}

static void                 refill(tunnel_t *t, line_t *l, bool stopped)
{
    if (stopped)
        return;
    est_fixture_t *f = estContext(t);
    if (replenish_remaining == 0)
        return;
    --replenish_remaining;
    if (replenish_requests_stop)
    {
        replenish_requests_stop = false;
        twfRequire(wloopRequestQuiesce(f->env.loop), "could not request stop from the synchronous producer");
    }
    tunnelNextUpstreamPayload(f->prev, l, estBytes(l, replenish_block, replenish_size));
}

static input_result_t failDuringPumpOutput(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t        *buf = inputTake(incoming);
    est_fixture_t *f = estContext(t);
    lineReuseBuffer(l, buf);
    /* An unsupported message type arriving during a protected pump
     * cannot close it before the previous handoff has settled. */
    const uint8_t invalid[] = {4, 0, 0, 0, 0, 0, 1, 0xff, 1, 0, 0, 0, 0};
    tunnelPrevDownstreamPayload(t, l, estBytes(l, invalid, sizeof(invalid)));
    twfRequire(lineCanStartWork(l, f->node) && tunnelReceiverPayloadPending(f->node, l, false) &&
                   ! f->up_finish_count && ! f->down_finish_count,
               "a carrier reply reentered its protected RTMP pump");
    return kInputReady;
}

static void testQueuedFailureDuringPump(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f        = &fixture.flow;
    twfOpenReader(&refilling_reader, f->prev, f->line, true, refill);
    replenish_size          = 1;
    replenish_remaining     = 1;
    replenish_requests_stop = false;
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "x", 1));
    f->next->fnPayloadU = failDuringPumpOutput;
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! lineIsAlive(f->line) && f->line->aborting && ! f->up_finish_count && ! f->down_finish_count &&
                   list_empty(&f->env.loop->deferred),
               "invalid protected refill did not abort exactly once");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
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
        twfOpenReader(&refilling_reader, f->prev, f->line, true, refill);
        replenish_size          = 1;
        replenish_remaining     = 256;
        replenish_requests_stop = ending == kStopPending;

        const uint8_t byte = 0x36;
        tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, &byte, 1));
        twfRequire(replenish_remaining == 256 && ! list_empty(&f->env.loop->deferred),
                   "producer resumed before the final wire write's feedback turn");
        discard wloopProcessEvents(f->env.loop, 0);
        twfRequire(lineIsAlive(f->line) && replenish_remaining > 0 && replenish_remaining < 255,
                   "synchronous replenishment did not finish a bounded pump batch");
        const unsigned pending = replenish_remaining;
        if (ending == kComplete)
        {
            exchangeWithPeer(&fixture, tunnelDownstreamPayload);
            twfRequire(replenish_remaining == 0, "later turns did not resume the retained pump work");
            unsigned received = 0;
            uint8_t  decoded;
            while (rtmpSessionTakePlain(fixture.peer->session, &decoded, 1) != 0)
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
        rtmpPeerDestroy(fixture.peer);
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
    tunnelHoldPressure(f->prev, f->line, false);
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, &upload, 1));
    for (size_t i = 0; i < sizeof(reply); ++i)
        twfRequire(rtmpPeerQueuePlain(fixture.peer, reply + i, 1), "could not queue in-flight peer replies");
    exchangeWithPeer(&fixture, tunnelDownstreamPayload);
    uint8_t received;
    twfRequire(rtmpSessionTakePlain(fixture.peer->session, &received, 1) == 1 && received == upload,
               "client failed to send application bytes with available credit");
    twfRequire(producerHeld(f, false) && f->down_len == 0,
               "a sendable upload released the carrier hold or delivered paused application bytes");

    f->on_down = pauseAfterDecodedPayload;
    tunnelReleaseDownstreamInput(f->prev, f->line);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(f->down_len == 1 && f->down[0] == reply[0] && producerHeld(f, false),
               "client failed to honor application Pause from inside the first decoded payload");
    tunnelReleaseDownstreamInput(f->prev, f->line);
    twfRequire(! producerHeld(f, false) && f->down_len == sizeof(reply) && memcmp(f->down, reply, sizeof(reply)) == 0,
               "client failed to release the remaining decoded bytes in order");
    ownerFinish(f, f->line);
    twfRequire(f->up_finish_count == 1 && f->down_finish_count == 0 && ! lineHasPeerWriteShutdown(f->line),
               "client application Finish must close only the carrier using its ordinary policy");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void restoreBothHolds(void *userdata)
{
    est_fixture_t *f = userdata;
    tunnelReleaseDownstreamInput(f->prev, f->line);
    tunnelReleaseUpstreamInput(f->next, f->line);
    tunnelHoldPressure(f->prev, f->line, false);
    tunnelHoldPressure(f->next, f->line, true);
}

static void testResumeRevokedDuringBatch(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f   = &fixture.flow;
    tunnelHoldPressure(f->prev, f->line, false);
    tunnelHoldPressure(f->next, f->line, true);
    const uint8_t held = 0x37;
    twfRequire(rtmpPeerQueuePlain(fixture.peer, &held, 1), "could not queue a paused reply");
    exchangeWithPeer(&fixture, tunnelDownstreamPayload);
    wloop_deferred_t wake = {0};
    twfRequire(wloopDefer(f->env.loop, &wake, restoreBothHolds, f), "could not schedule RTMP pressure changes");
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! wloopDeferPending(&wake) && producerHeld(f, true) && producerHeld(f, false) && f->down_len == 0,
               "a transient Resume released a producer or a held record");
    tunnelReleaseDownstreamInput(f->prev, f->line);
    tunnelReleaseUpstreamInput(f->next, f->line);
    twfRequire(! producerHeld(f, true) && ! producerHeld(f, false) && f->down_len == 1 && f->down[0] == held,
               "stable Resume left held work");
    ownerFinish(f, f->line);
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testHighWaterDuringFeedback(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f           = &fixture.flow;
    const uint8_t  bytes[1024] = {0x45};
    uint8_t       *wire        = memoryAllocate(RTMP_SESSION_HIGH_WATER + 32768);
    size_t         used        = 0;
    for (unsigned i = 0; i < RTMP_SESSION_HIGH_WATER / sizeof(bytes) + 2; ++i)
    {
        bool   progress, data;
        size_t length = i < 2 ? 1 : sizeof(bytes);
        twfRequire(rtmpPeerQueuePlain(fixture.peer, bytes, length) && rtmpPeerStep(fixture.peer, 1, &progress) &&
                       progress,
                   "could not encode an in-flight reply");
        size_t n =
            rtmpSessionTakeWire(fixture.peer->session, wire + used, RTMP_SESSION_HIGH_WATER + 32768 - used, &data);
        twfRequire(n > length && data, "missing reply record");
        used += n;
        if (i == 1)
        {
            tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, wire, used));
            twfRequire(f->down_len == 1 && ! list_empty(&f->env.loop->deferred),
                       "first reply did not leave the second behind feedback");
            used = 0;
        }
    }
    tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, wire, used));
    memoryFree(wire);
    twfRequire(producerHeld(f, false) && f->down_len == 1 && tunnelInputBytes(f->node, f->line, false) == used &&
                   lineInputCost(f->line, false).bytes == used,
               "deferred pump did not retain and charge the full wire arrival in WW");
    ownerFinish(f, f->line);
    twfRequire(list_empty(&f->env.loop->deferred) && ! lineInputCost(f->line, false).charge,
               "application Finish left carrier input or a receive continuation");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void injectEmptyCarrierPayload(est_fixture_t *f, line_t *l)
{
    const uint8_t unused = 0;
    tunnelNextUpstreamPayload(f->prev, l, estBytes(l, &unused, 0));
}

static void initSynchronousBackend(est_fixture_t *f, line_t *l)
{
    rtmp_peer_fixture_t *startup = (rtmp_peer_fixture_t *) f;
    startup->in_backend_init     = true;
    twfRequire(f->init_count == 1 && f->est_count == 0, "server entered backend twice or after transport Est");
    tunnelPrevDownstreamEst(f->next, l);
    tunnelPrevDownstreamEst(f->next, l);
    twfRequire(f->est_count == 0, "backend Est interrupted the backend Init handler");
    twfRequire(producerHeld(f, false), "backend Init did not inherit the carrier hold");
    tunnelPrevDownstreamPayload(f->next, l, estBytes(l, backend_banner, sizeof(backend_banner)));
    startup->in_backend_init = false;
}

static void initServer(rtmp_peer_fixture_t *startup, node_t *metadata, est_inject_fn on_init)
{
    est_fixture_t *f = &startup->flow;
    setupFixture(f, metadata, true);
    startup->peer = rtmpPeerCreate(false, "waterwall", "tunnel", "rtmp://localhost/waterwall", 1024, 256 * 1024);
    startup->carrier_writes  = 0;
    startup->in_backend_init = false;
    twfRequire(startup->peer != NULL && rtmpSessionStart(startup->peer->session), "could not start the RTMP peer");
    f->prev->fnPayloadD = capturePeerInput;
    f->on_init          = on_init;
    f->on_est           = injectEmptyCarrierPayload;

    tunnelNextUpstreamInit(f->prev, f->line);
    if (relay_carrier)
        tunnelMakeTransparent(f->prev->next, f->line);
    tunnelHoldPressure(f->prev, f->line, false);
    twfRequire(f->init_count == 0 && ! lineTunnelIsAttached(f->line, f->next),
               "startup pressure reached the backend before Init");
}

static void startServer(rtmp_peer_fixture_t *startup, node_t *metadata)
{
    est_fixture_t *f = &startup->flow;
    initServer(startup, metadata, initSynchronousBackend);
    exchangeWithPeer(startup, tunnelUpstreamPayload);
    uint8_t received[sizeof(backend_banner)];
    twfRequire(lineIsAlive(f->line) && f->est_count == 2 && rtmpSessionIsActive(startup->peer->session) &&
                   rtmpSessionPeekPlain(startup->peer->session) == 0,
               "carrier hold blocked publication or released the backend Init banner early");
    twfRequire(producerHeld(f, false), "server did not retain the carrier's hold");
    twfRequire(twfComponentTimers(f->env.loop) == 0, "active, drained server left a setup or send timer");
    tunnelReleaseDownstreamInput(f->prev, f->line);
    exchangeWithPeer(startup, tunnelUpstreamPayload);
    twfRequire(rtmpSessionTakePlain(startup->peer->session, received, sizeof(received)) == sizeof(received) &&
                   memoryCompare(received, backend_banner, sizeof(received)) == 0,
               "server did not transfer the exact backend Init banner after Resume");
    twfRequire(! producerHeld(f, false), "clearing the received hold did not release the backend producer");
}

static void testServerSynchronousBackend(void)
{
    rtmp_peer_fixture_t startup;
    node_t              metadata;
    startServer(&startup, &metadata);
    est_fixture_t *f = &startup.flow;
    nextFinish(f, f->line);
    twfRequire(f->down_finish_count == 1 && f->up_finish_count == 0 && ! lineHasPeerWriteShutdown(f->line),
               "server application Finish must close only the carrier using its ordinary policy");
    rtmpPeerDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

static void testServerRequestBeforeBackendEst(void)
{
    static const uint8_t request[] = {0, 0x50, 0xff};
    rtmp_peer_fixture_t  fixture;
    node_t               metadata;
    est_fixture_t       *f = &fixture.flow;
    initServer(&fixture, &metadata, NULL);
    twfRequire(rtmpPeerQueuePlain(fixture.peer, request, sizeof(request)), "could not queue the early request");
    exchangeWithPeer(&fixture, tunnelUpstreamPayload);
    twfRequire(rtmpSessionIsActive(fixture.peer->session) && f->init_count == 1 && f->est_count == 0 &&
                   f->up_len == sizeof(request) && memcmp(f->up, request, sizeof(request)) == 0,
               "server did not deliver the first request without a backend Est");

    twfRequire(twfComponentTimers(f->env.loop) == 0, "publication kept the setup timer while waiting for backend Est");
    now_us += UINT64_C(11000000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line), "server expired an active session without a backend Est");
    tunnelReleaseDownstreamInput(f->prev, f->line);
    tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, backend_banner, sizeof(backend_banner)));
    exchangeWithPeer(&fixture, tunnelUpstreamPayload);
    uint8_t reply[sizeof(backend_banner)];
    twfRequire(rtmpSessionTakePlain(fixture.peer->session, reply, sizeof(reply)) == sizeof(reply) &&
                   memcmp(reply, backend_banner, sizeof(reply)) == 0,
               "server waited for backend Est before sending its response");

    tunnelPrevDownstreamEst(f->next, f->line);
    tunnelPrevDownstreamEst(f->next, f->line);
    exchangeWithPeer(&fixture, tunnelUpstreamPayload);
    twfRequire(lineIsAlive(f->line) && f->est_count == 2 && f->init_count == 1 && f->up_len == sizeof(request) &&
                   rtmpSessionIsActive(fixture.peer->session) && twfComponentTimers(f->env.loop) == 0,
               "late or repeated Est restarted the publication or lost a transport notification");
    ownerFinish(f, f->line);
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void closeWithEmptyPayload(est_fixture_t *f, line_t *l)
{
    tunnelPrevDownstreamPayload(f->next, l, estBytes(l, "", 0));
    nextFinish(f, l);
}

static void closeWithBanner(est_fixture_t *f, line_t *l)
{
    initSynchronousBackend(f, l);
    nextFinish(f, l);
}

static void checkServerFinishFromBackendInit(est_inject_fn on_init, bool owes_banner)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    est_fixture_t      *f = &fixture.flow;
    initServer(&fixture, &metadata, on_init);
    exchangeWithPeer(&fixture, tunnelUpstreamPayload);

    bool progress;
    do
    {
        twfRequire(rtmpPeerStep(fixture.peer, 0, &progress), "peer rejected the final server output");
    } while (progress);
    twfRequire(! lineIsAlive(f->line) && f->line->aborting == owes_banner &&
                   ! rtmpSessionIsActive(fixture.peer->session) && f->init_count == 1 && f->up_finish_count == 0 &&
                   f->down_finish_count == ! owes_banner,
               "refused publication waited for setup timeout or lost an owed banner behind a clean Finish");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testServerFinishFromBackendInit(void)
{
    checkServerFinishFromBackendInit(nextFinish, false);
    checkServerFinishFromBackendInit(closeWithEmptyPayload, false);
    checkServerFinishFromBackendInit(closeWithBanner, true);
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
        tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, block, sizeof(block)));
        discard wloopProcessEvents(f->env.loop, 0);
        twfRequire(lineIsAlive(f->line), "send credit or test queue failed before the stall");
    }
    twfRequire(producerHeld(f, false) && twfComponentTimers(f->env.loop) == 1,
               "credit stall did not hold the producer and arm its deadline");

    now_us += UINT64_C(15000000);
    tunnelPrevDownstreamEst(f->next, f->line);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line), "send deadline expired early");
    now_us += UINT64_C(15001000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! lineIsAlive(f->line) && ! lineHasPeerWriteShutdown(f->line) && f->line->aborting &&
                   ! f->up_finish_count && ! f->down_finish_count,
               "stalled send did not cancel exactly once at the original deadline");
    rtmpPeerDestroy(startup.peer);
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
    tunnelHoldPressure(f->next, f->line, true);
    static const uint8_t block[8192] = {0x42};
    tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, block, 1));
    twfRequire(producerHeld(f, true), "sendable reverse byte reopened paused carrier");

    for (unsigned i = 0; i < 40; ++i)
    {
        tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, block, sizeof(block)));
        discard wloopProcessEvents(f->env.loop, 0);
    }
    twfRequire(lineIsAlive(f->line) && ! producerHeld(f, true),
               "blocked encoded tail did not reopen the carrier once for credit");

    static const uint8_t held[] = "incoming";
    twfRequire(rtmpPeerQueuePlain(startup.peer, held, sizeof(held)), "could not queue peer data alongside ACKs");
    size_t received = 0;
    for (unsigned step = 0; step < 1024; ++step)
    {
        bool progress;
        twfRequire(rtmpPeerStep(startup.peer, step, &progress), "credit exchange failed");
        uint8_t wire[RTMP_SESSION_WIRE_MAX];
        size_t  n;
        while ((n = rtmpSessionTakeWire(startup.peer->session, wire, sizeof(wire), NULL)) != 0)
        {
            tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, wire, n));
            twfRequire(lineIsAlive(f->line), "server closed during credit exchange");
            progress = true;
        }
        uint8_t decoded[sizeof(block)];
        while ((n = rtmpSessionTakePlain(startup.peer->session, decoded, sizeof(decoded))) != 0)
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
    twfRequire(received == 1 + 40 * sizeof(block) && producerHeld(f, true),
               "credit recovery did not drain the tail and restore carrier pressure");
    twfRequire(f->up_len == 0, "credit reads sent data to the paused application");
    tunnelReleaseUpstreamInput(f->next, f->line);
    twfRequire(! producerHeld(f, true) && f->up_len == sizeof(held) && memcmp(f->up, held, sizeof(held)) == 0,
               "application Resume did not release buffered receive data");
    nextFinish(f, f->line);
    rtmpPeerDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

typedef enum
{
    kEofInSeparateRead,
    kEofWithFinalData,
    kEofBehindGate,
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
    // WW retires the sending slot after forwarding. destroyFixture checks cleanup.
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
    TunnelPayloadSender      receive  = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
    const size_t            *received = server ? &f->up_len : &f->down_len;
    const uint8_t           *bytes    = server ? f->up : f->down;
    if (server)
    {
        f->next->fnFinishU = finishAfterDecodedTail;
        if (finish_during_delivery)
            f->on_up = nextFinish;
    }
    else
    {
        f->prev->fnFinishD = finishAfterDecodedTail;
        if (finish_during_delivery)
            f->on_down = ownerFinish;
    }
    uint8_t wire[256];
    size_t  used = 0;
    for (size_t i = 0; i < sizeof(decoded_tail); i += 2)
    {
        bool progress, data;
        twfRequire(rtmpPeerQueuePlain(startup.peer, decoded_tail + i, 2) && rtmpPeerStep(startup.peer, 1, &progress) &&
                       progress,
                   "could not encode the final application messages");
        const size_t n = rtmpSessionTakeWire(startup.peer->session, wire + used, sizeof(wire) - used, &data);
        twfRequire(n && data, "expected an application data chunk");
        used += n;
    }

    if (close != kEofInSeparateRead)
    {
        if (server)
            tunnelHoldPressure(f->next, f->line, true);
        else
            tunnelHoldPressure(f->prev, f->line, false);
    }
    if (close == kEofBehindGate)
        twfParkPayload(&reply_gate, server ? f->next : f->prev, f->line, server);
    if (close == kEofWithFinalData || close == kEofBehindGate)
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
        discard wloopProcessEvents(f->env.loop, 0);
        twfRequire(*received == sizeof(decoded_tail), "application data was delayed until EOF");
        receive(f->node, f->line, estBytes(f->line, eof, sizeof(eof)));
    }
    if (close == kEofBehindGate)
    {
        twfRequire(lineIsAlive(f->line) && ! *received &&
                       tunnelReceiverPayloadPending(server ? f->next : f->prev, f->line, server) &&
                       ! lineTunnelIsAttached(f->line, f->node),
                   "terminal handoff did not outlive its sender");
        twfReleasePayload(&reply_gate);
    }
    const size_t   expected           = finish_during_delivery ? 2 : sizeof(decoded_tail);
    const unsigned application_finish = server ? f->up_finish_count : f->down_finish_count;
    const unsigned carrier_finish     = server ? f->down_finish_count : f->up_finish_count;
    twfRequire(*received == expected && memcmp(bytes, decoded_tail, expected) == 0,
               "decoded bytes lost, reordered, or delivered after the application closed");
    twfRequire(! lineIsAlive(f->line) && application_finish == (unsigned) ! finish_during_delivery &&
                   carrier_finish == (unsigned) (close != kPhysicalCarrierFinish),
               "terminal delivery lost or reflected Finish");
    rtmpPeerDestroy(startup.peer);
    destroyFixture(f, &metadata);
}

static input_result_t rejectFinishedCarrierPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(l, buf);
    twfRequire(false, "terminal receive drain wrote to the finished carrier");
    return kInputReady;
}

static void replenishTerminalInput(est_fixture_t *f, line_t *l)
{
    const uint8_t byte = 0xff;
    /* Both directions are closed to producers before any final handoff. */
    tunnelNextUpstreamPayload(f->prev, l, estBytes(l, &byte, 1));
    tunnelPrevDownstreamPayload(f->next, l, estBytes(l, &byte, 1));
}

static size_t accepted_batch_bytes;

static void finishAfterAcceptedBatch(tunnel_t *t, line_t *l)
{
    const est_fixture_t *f      = estContext(t);
    const size_t         length = t == f->next ? f->up_len : f->down_len;
    twfRequire(length == accepted_batch_bytes, "application received Finish before the complete accepted batch");
    // WW retires the sending slot after forwarding. destroyFixture checks cleanup.
    estFinish(t, l);
}

typedef enum
{
    kReceiveLoopOpen,
    kReceiveLoopRequested,
    kReceiveLoopQuiesced
} receive_loop_phase_t;

static size_t encodeReceiveRecords(rtmp_test_peer_t *peer, uint8_t *wire, size_t capacity, uint8_t *expected,
                                   size_t first, size_t count)
{
    size_t used = 0;
    for (size_t i = first; i < first + count; ++i)
    {
        expected[i] = (uint8_t) (i * 29 + 7);
        bool progress, data;
        twfRequire(rtmpPeerQueuePlain(peer, expected + i, 1) && rtmpPeerStep(peer, 1, &progress) && progress,
                   "could not encode the accepted receive batch");
        const size_t length = rtmpSessionTakeWire(peer->session, wire + used, capacity - used, &data);
        twfRequire(length != 0 && data, "expected a one-byte application record");
        used += length;
    }
    return used;
}

static void checkReceiveBoundary(bool server, size_t tail, bool stream_eof)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    if (server)
        startServer(&fixture, &metadata);
    else
        startClient(&fixture, &metadata);
    est_fixture_t           *f       = &fixture.flow;
    TunnelPayloadSender      receive = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
    uint8_t                  expected[2], wire[96];
    size_t                   used = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, 1);
    twfRequire(used == 27, "expected a 12-byte header and a 15-byte data body");
    if (stream_eof)
    {
        /* Set Chunk Size to 14. The next 15-byte body needs a continuation
         * even though the parser is between chunks when StreamEOF arrives. */
        static const uint8_t set_chunk_size[] = {2, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0, 0, 0, 0, 14};
        memcpy(wire + used, set_chunk_size, sizeof(set_chunk_size));
        used += sizeof(set_chunk_size);
    }
    const size_t record = encodeReceiveRecords(fixture.peer, wire + used, sizeof(wire) - used, expected, 1, 1);
    twfRequire(record == 27 && tail <= record, "unexpected second record size");
    receive(f->node, f->line, estBytes(f->line, wire, used + tail));
    twfRequire(lineIsAlive(f->line), "incomplete application record closed before EOF");
    if (stream_eof)
        receive(f->node, f->line, estBytes(f->line, eof, sizeof(eof)));
    else if (server)
        ownerFinish(f, f->line);
    else
        nextFinish(f, f->line);

    const size_t count     = tail == record ? 2 : 1;
    const bool   truncated = tail && tail < record;
    twfRequire((server ? f->up_len : f->down_len) == count && memcmp(server ? f->up : f->down, expected, count) == 0,
               "carrier end delivered the wrong application bytes");
    twfRequire(! lineIsAlive(f->line) && f->line->aborting == truncated && ! lineInputCost(f->line, server).charge &&
                   (server ? f->up_finish_count : f->down_finish_count) == (unsigned) ! truncated &&
                   ! (server ? f->down_finish_count : f->up_finish_count),
               "carrier end did not distinguish a complete message from a truncated one");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testReceiveRecordBoundary(void)
{
    for (unsigned server = 0; server < 2; ++server)
    {
        for (size_t tail = 0; tail <= 27; ++tail)
            checkReceiveBoundary(server, tail, false);
        checkReceiveBoundary(server, 26, true);
    }
}

static void queueFinalRecord(est_fixture_t *f, line_t *l)
{
    rtmp_peer_fixture_t     *fixture = (rtmp_peer_fixture_t *) f;
    TunnelPayloadSender      receive = f->on_up != NULL ? tunnelUpstreamPayload : tunnelDownstreamPayload;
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

        /* One inline record leaves 63 deliveries for the owner turn.
         * The last step parses the nested record and StreamEOF. */
        uint8_t      expected[65], wire[2048];
        const size_t n                   = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, 64);
        expected[64]                     = expected[0];
        TunnelPayloadSender receive      = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
        receive(f->node, f->line, estBytes(f->line, wire, n));
        twfRequire((server ? f->up_len : f->down_len) == 1, "decoded records overran the feedback boundary");
        discard wloopProcessEvents(f->env.loop, 0);
        if (lineIsAlive(f->line))
        {
            /* A reverse write before a deferred close used to discard the final decoded record. */
            TunnelPayloadSender reverse = server ? tunnelDownstreamPayload : tunnelUpstreamPayload;
            reverse(f->node, f->line, estBytes(f->line, "x", 1));
        }
        twfRequire((server ? f->up_len : f->down_len) == sizeof(expected) &&
                       memcmp(server ? f->up : f->down, expected, sizeof(expected)) == 0,
                   "StreamEOF at the pump limit lost the final record");
        twfRequire(! lineIsAlive(f->line) && f->up_finish_count == 1 && f->down_finish_count == 1 &&
                       list_empty(&f->env.loop->deferred),
                   "StreamEOF left a deferred close or misdirected Finish");
        rtmpPeerDestroy(fixture.peer);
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
    TunnelPayloadSender      receive  = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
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
    twfRequire(lineIsAlive(f->line) && *received > 0 && *received < 400 && ! list_empty(&f->env.loop->deferred) &&
                   tunnelInputBytes(f->node, f->line, server) == used - RTMP_SESSION_INPUT_SLICE,
               "receive batch did not leave the raw suffix in WW for the deferred pump");
    if (phase != kReceiveLoopOpen)
        twfRequire(wloopRequestQuiesce(f->env.loop), "could not request receive-loop quiescence");
    if (phase == kReceiveLoopQuiesced)
    {
        wloopBeginQuiesce(f->env.loop);
        tunnelDispatchQuiesce(&f->env.worker);
        wloopQuiesceNormalWork(f->env.loop);
    }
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
        f->next->fnFinishU  = finishAfterAcceptedBatch;
        f->prev->fnPayloadD                    = rejectFinishedCarrierPayload;
        f->on_up                               = finish_during_delivery ? nextFinish : replenishTerminalInput;
        ownerFinish(f, f->line);
    }
    else
    {
        f->prev->fnFinishD  = finishAfterAcceptedBatch;
        f->next->fnPayloadU                    = rejectFinishedCarrierPayload;
        f->on_down                             = finish_during_delivery ? ownerFinish : replenishTerminalInput;
        nextFinish(f, f->line);
    }
    if (phase == kReceiveLoopQuiesced)
    {
        tunnelDispatchDrain(&f->env.worker);
        twfRequire(! lineIsAlive(f->line) && f->line->aborting && *received == before_finish && ! f->up_finish_count &&
                       ! f->down_finish_count,
                   "worker drain issued normal callbacks for a canceled receive batch");
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
        return;
    }
    const size_t expected_length = finish_during_delivery ? before_finish + 1 : accepted_batch_bytes;
    twfRequire(*received == expected_length && memcmp(bytes, expected, expected_length) == 0,
               "carrier Finish lost, reordered, replenished, or over-delivered accepted bytes");
    const unsigned application_finish = server ? f->up_finish_count : f->down_finish_count;
    const unsigned carrier_finish     = server ? f->down_finish_count : f->up_finish_count;
    twfRequire(! lineIsAlive(f->line) && application_finish == (unsigned) ! finish_during_delivery &&
                   carrier_finish == 0,
               "terminal receive drain lost or reflected Finish");
    /* Each terminal payload tried to replenish the session. Reversed
     * submissions can remain in dispatch after the slot retired. */
    if (phase == kReceiveLoopOpen)
    {
        for (size_t turn = 0; turn <= accepted_batch_bytes / kTunnelDispatchQuantum + 1 &&
                              wloopDeferPending(&f->env.worker.dispatch.wake);
             ++turn)
            discard wloopProcessEvents(f->env.loop, 0);
    }
    else
    {
        tunnelDispatchQuiesce(&f->env.worker);
        tunnelDispatchDrain(&f->env.worker);
    }
    twfRequire(*received == expected_length && lineRunnableEventCount(f->line) == 0 &&
                   list_empty(&f->env.loop->deferred),
               "carrier Finish left a runnable pump continuation");
    rtmpPeerDestroy(fixture.peer);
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
    twfRequire(! producerHeld(f, false), "reverse producer submitted data while paused");
    const bool waiting = ! list_empty(&f->env.loop->deferred);
    tunnelPrevDownstreamPayload(f->next, f->line, estBytes(f->line, block, sizeof(block)));
    if (! waiting)
        discard wloopProcessEvents(f->env.loop, 0);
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
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, wire, n));
    sendReverseBlock(f);
    for (unsigned i = 0; i < 5; ++i)
        discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && producerHeld(f, false) && f->up_len > 300 && f->up_len < sizeof(expected) &&
                   ! list_empty(&f->env.loop->deferred),
               "expected a blocked reverse send during receive work");
    now_us += UINT64_C(30001000);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(! lineIsAlive(f->line) && f->line->aborting && ! f->up_finish_count && ! f->down_finish_count,
               "ongoing receive work postponed the send-stall deadline");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void deliverPeerAck(rtmp_peer_fixture_t *fixture, TunnelPayloadSender receive)
{
    est_fixture_t *f = &fixture->flow;
    for (unsigned step = 0; step < 256; ++step)
    {
        bool progress, data;
        twfRequire(rtmpPeerStep(fixture->peer, step, &progress) && progress, "peer stalled before its first ACK");
        uint8_t ack[RTMP_SESSION_WIRE_MAX];
        size_t  length = rtmpSessionTakeWire(fixture->peer->session, ack, sizeof(ack), &data);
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

static void checkCreditUpload(rtmp_test_peer_t *peer, const uint8_t *expected, size_t length)
{
    bool progress;
    do
    {
        twfRequire(rtmpPeerStep(peer, 1, &progress), "peer rejected final carrier data");
    } while (progress);
    uint8_t bytes[16384];
    for (size_t offset = 0; offset < length; offset += sizeof(bytes))
    {
        const size_t count = min(sizeof(bytes), length - offset);
        twfRequire(rtmpSessionTakePlain(peer->session, bytes, sizeof(bytes)) == count &&
                       memcmp(bytes, expected + offset, count) == 0,
                   "peer lost part of the credit-limited upload");
    }
}

/* One maximum application handoff spans several 256 KiB credit windows.
 * The pending plaintext stays in WW through Finish and successive ACKs. */
static void testFullHandoffAcrossCreditWindows(void)
{
    static uint8_t block[kTunnelPayloadHandoffBytes];
    for (size_t i = 0; i < sizeof(block); ++i)
        block[i] = (uint8_t) (i ^ (i >> 8) ^ (i >> 16));
    for (unsigned server = 0; server < 2; ++server)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        (server ? startServer : startClient)(&fixture, &metadata);
        est_fixture_t *f = &fixture.flow;
        (server ? tunnelPrevDownstreamPayload : tunnelNextUpstreamPayload)(
            server ? f->next : f->prev, f->line, estBytes(f->line, block, sizeof(block)));
        (server ? nextFinish : ownerFinish)(f, f->line);
        twfRequire(tunnelFinishIsDeferred(f->node, f->line) && tunnelInputBytes(f->node, f->line, ! server) &&
                       lineInputCost(f->line, ! server).charge,
                   "RTMP did not retain the unencoded suffix through application Finish");
        exchangeWithPeer(&fixture, server ? tunnelUpstreamPayload : tunnelDownstreamPayload);
        twfRequire(! lineIsAlive(f->line) && ! f->line->aborting && f->up_finish_count == ! server &&
                       f->down_finish_count == server && ! lineInputCost(f->line, true).charge &&
                       ! lineInputCost(f->line, false).charge,
                   "RTMP failed to finish the maximum handoff or leaked input");
        checkCreditUpload(fixture.peer, block, sizeof(block));
        twfRequire(! rtmpSessionPeekPlain(fixture.peer->session), "RTMP duplicated the end of the handoff");
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static void testCreditBeforeApplicationFinish(void)
{
    static const uint8_t block[256 * 1024] = {0x70};
    for (unsigned server = 0; server < 2; ++server)
        for (unsigned paused = 0; paused < 2; ++paused)
        {
            rtmp_peer_fixture_t fixture;
            node_t              metadata;
            (server ? startServer : startClient)(&fixture, &metadata);
            est_fixture_t           *f       = &fixture.flow;
            tunnel_t                *app     = server ? f->next : f->prev;
            TunnelPayloadSender      send    = server ? tunnelPrevDownstreamPayload : tunnelNextUpstreamPayload;
            TunnelPayloadSender      receive = server ? tunnelUpstreamPayload : tunnelDownstreamPayload;
            uint8_t                  expected[2], wire[64];
            const size_t             n = encodeReceiveRecords(fixture.peer, wire, sizeof(wire), expected, 0, 2);
            if (paused)
                tunnelHoldPressure(app, f->line, server);

            /* Both writes precede pressure feedback. Credit holds the first
             * write in RTMP and the second in dispatch, ahead of Finish. */
            wloopEnterOperation();
            send(app, f->line, estBytes(f->line, block, sizeof(block)));
            send(app, f->line, estBytes(f->line, "Z", 1));
            (server ? nextFinish : ownerFinish)(f, f->line);
            wloopLeaveOperation(f->env.loop);
            twfRequire(! lineTunnelIsAttached(f->line, app) &&
                           tunnelReceiverPayloadPending(f->node, f->line, ! server) &&
                           ! tunnelFinishIsDeferred(f->node, f->line) && twfComponentTimers(f->env.loop) == 1,
                       "application Finish did not wait behind the credit-limited upload");

            /* Two obsolete replies in one read must not consume both the
             * receive turn and the following ACK's turn. No more input arrives. */
            receive(f->node, f->line, estBytes(f->line, wire, n));
            deliverPeerAck(&fixture, receive);
            for (unsigned turn = 0; turn < 4 && lineIsAlive(f->line); ++turn)
                discard wloopProcessEvents(f->env.loop, 0);
            twfRequire(! lineIsAlive(f->line) && ! f->line->aborting && ! (server ? f->up_len : f->down_len) &&
                           f->up_finish_count == ! server && f->down_finish_count == server,
                       "replies to a retired application stranded the ACK or reflected Finish");

            checkCreditUpload(fixture.peer, block, sizeof(block));
            uint8_t last;
            twfRequire(rtmpSessionTakePlain(fixture.peer->session, &last, 1) == 1 && last == 'Z' &&
                           ! rtmpSessionPeekPlain(fixture.peer->session),
                       "Finish lost or duplicated the parked write");
            rtmpPeerDestroy(fixture.peer);
            destroyFixture(f, &metadata);
        }
}

static void blockClientHandshake(est_fixture_t *f, line_t *l)
{
    twfParkPayload(&wire_gate, f->next, l, true);
}

/* The carrier has read EOF, but its own Finish must wait for a write
 * already in dispatch. Exercise both ways RTMP can observe expiry. */
static void drainAtRtmpDeadline(est_fixture_t *f, bool server, uint64_t timeout_us, bool pump_first)
{
    tunnel_t      *wire  = server ? f->prev : f->next;
    tunnel_drain_t write = {0};
    twfRequire(tunnelReceiverPayloadPending(wire, f->line, ! server) && twfComponentTimers(f->env.loop) == 1 &&
                   tunnelRetainDrain(wire, f->line, &write),
               "expected a parked wire write and an RTMP deadline");
    if (pump_first)
    {
        // Submit the final read and EOF in one adapter turn. The read
        // must drive the pump at the deadline before the timer callback.
        wloopEnterOperation();
        tunnelHoldInput(f->node, f->line, server);
        (server ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(wire, f->line, estBytes(f->line, "", 0));
        twfRequire(tunnelReceiverPayloadPending(f->node, f->line, server), "missing final carrier read");
    }
    tunnelCloseAfterInput(wire, f->line, ! server);
    const uint64_t deadline = twfCloseDeadlineMS(f->line);
    now_us += timeout_us;
    twfRequire(now_us / 1000U < deadline && tunnelOutputSealed(f->node, f->line, ! server) &&
                   ! tunnelOutputSealed(f->node, f->line, server),
               "expected only the carrier to have closed");
    if (pump_first)
    {
        twfRequire(tunnelReceiverPayloadPending(f->node, f->line, server), "final read advanced before the deadline");
        tunnelReleaseInput(f->node, f->line, server);
        wloopLeaveOperation(f->env.loop);
    }
    else
        discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && ! f->line->aborting && ! twfComponentTimers(f->env.loop) &&
                   twfCloseDeadlineMS(f->line) == deadline && tunnelReceiverPayloadPending(wire, f->line, ! server),
               "RTMP timeout canceled an earlier carrier write or changed its close deadline");
    twfRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &wire_gate), "carrier lost its write wake after EOF");
    twfRequire(! lineIsAlive(f->line) && ! f->line->aborting && f->down_finish_count == 1 &&
                   f->up_finish_count == f->init_count,
               "ordered carrier close lost or repeated Finish");
}

static void testSetupDeadlineAfterCarrierEOF(void)
{
    for (unsigned server = 0; server < 2; ++server)
    {
        rtmp_peer_fixture_t fixture = {0};
        est_fixture_t      *f       = &fixture.flow;
        node_t              metadata;
        if (server)
        {
            initServer(&fixture, &metadata, NULL);
            twfParkPayload(&wire_gate, f->prev, f->line, false);
            uint8_t hello[1537];
            twfRequire(rtmpSessionTakeWire(fixture.peer->session, hello, sizeof(hello), NULL) == sizeof(hello),
                       "client peer did not produce C0/C1");
            tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, hello, sizeof(hello)));
        }
        else
        {
            setupFixture(f, &metadata, false);
            f->on_init          = blockClientHandshake;
            f->next->fnPayloadU = countClientWire;
            tunnelNextUpstreamInit(f->prev, f->line);
        }
        drainAtRtmpDeadline(f, server, UINT64_C(10000000), false);
        if (server)
        {
            bool progress;
            twfRequire(! f->init_count && fixture.carrier_writes == 1 && rtmpPeerStep(fixture.peer, 1, &progress) &&
                           progress && rtmpSessionPeekWire(fixture.peer->session, false),
                       "server lost its handshake reply or opened the backend");
            rtmpPeerDestroy(fixture.peer);
        }
        else
            twfRequire(f->up_len == 1537, "client lost or repeated its initial handshake");
        destroyFixture(f, &metadata);
    }
}

static void testSendDeadlineAfterCarrierEOF(void)
{
    static const uint8_t block[256 * 1024 + 1] = {0x70};
    for (unsigned server = 0; server < 2; ++server)
        for (unsigned pump_first = 0; pump_first < 2; ++pump_first)
        {
            rtmp_peer_fixture_t fixture;
            node_t              metadata;
            (server ? startServer : startClient)(&fixture, &metadata);
            est_fixture_t *f    = &fixture.flow;
            tunnel_t      *app  = server ? f->next : f->prev;
            tunnel_t      *wire = server ? f->prev : f->next;
            (server ? tunnelPrevDownstreamPayload
                    : tunnelNextUpstreamPayload)(app, f->line, estBytes(f->line, block, sizeof(block)));
            twfRequire(twfComponentTimers(f->env.loop) == 1, "peer credit did not stall the upload");

            /* The first ACK releases one more 16 KiB write. The remaining
             * private byte keeps the send-stall timer armed. */
            const unsigned before = fixture.carrier_writes;
            wloopEnterOperation();
            deliverPeerAck(&fixture, server ? tunnelUpstreamPayload : tunnelDownstreamPayload);
            twfRequire(tunnelReceiverPayloadPending(wire, f->line, ! server), "ACK did not queue its wire reversal");
            twfParkPayload(&wire_gate, wire, f->line, ! server);
            wloopLeaveOperation(f->env.loop);
            drainAtRtmpDeadline(f, server, UINT64_C(30000000), pump_first);
            twfRequire(fixture.carrier_writes == before + 1, "wire lost or repeated the released write");
            checkCreditUpload(fixture.peer, block, sizeof(block) - 1);
            twfRequire(! rtmpSessionPeekPlain(fixture.peer->session), "a new RTMP write escaped after carrier EOF");
            rtmpPeerDestroy(fixture.peer);
            destroyFixture(f, &metadata);
        }
}

static void deferWireFinish(tunnel_t *wire, line_t *line)
{
    estFinish(wire, line);
    tunnelDeferFinish(wire, line);
}

static void finishWireDrain(void *userdata)
{
    tunnel_t *wire = userdata;
    tunnelCompleteFinish(wire, estContext(wire)->line);
}

static void testLastWireWriteEOF(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        const bool          server = mode != 0;
        relay_carrier              = mode == 2;
        (server ? startServer : startClient)(&fixture, &metadata);
        est_fixture_t *f     = &fixture.flow;
        tunnel_t      *relay = relay_carrier ? f->prev->next : NULL;
        relay_carrier        = false;
        tunnel_t *wire       = server ? f->prev : f->next;
        tunnel_t *app        = server ? f->next : f->prev;
        if (server)
            wire->fnFinishD = deferWireFinish;
        else
            wire->fnFinishU = deferWireFinish;
        const unsigned before = fixture.carrier_writes;

        // The adapter accepted the write but still owns its socket drain.
        // EOF seals the wire before RTMP checks whether to restart the producer.
        tunnel_drain_t write = {0};
        twfRequire(tunnelRetainDrain(wire, f->line, &write), "wire could not retain the last write");
        (server ? tunnelPrevDownstreamPayload : tunnelNextUpstreamPayload)(app, f->line, estBytes(f->line, "A", 1));
        twfRequire(fixture.carrier_writes == before + 1, "wire did not accept the last write");
        tunnelHoldInput(wire, f->line, ! server);
        tunnelCloseAfterInput(wire, f->line, ! server);
        discard wloopProcessEvents(f->env.loop, 0);
        twfRequire(tunnelFinishIsDeferred(wire, f->line) && lineCanStartWork(f->line, app) &&
                       ! tunnelNotifyPending(f->node, f->line, ! server, kNotifyGateOpen) &&
                       list_empty(&f->env.loop->deferred),
                   "RTMP polled a sealed carrier during its final write");
        twfRequire(producerHeld(f, ! server), "RTMP restarted application reads after the carrier sealed");
        twfRequire(tunnelRunDrain(&write, finishWireDrain, wire), "wire lost its drain wake");
        twfRequire(! lineIsAlive(f->line) && ! f->line->aborting && f->up_finish_count == 1 &&
                       f->down_finish_count == 1 && fixture.carrier_writes == before + 1,
                   "wire drain lost the last write or repeated Finish");
        checkCreditUpload(fixture.peer, (const uint8_t *) "A", 1);
        twfRequire(! rtmpSessionPeekPlain(fixture.peer->session), "wire drain duplicated the payload");
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
        if (relay)
            tunnelDestroy(relay);
    }
}

static void writeAndCloseOnEst(est_fixture_t *f, line_t *l)
{
    tunnelNextUpstreamPayload(f->prev, l, estBytes(l, "A", 1));
    ownerFinish(f, l);
}

static input_result_t closeAfterWireWrite(tunnel_t *wire, line_t *l, input_t *input)
{
    capturePeerInput(wire, l, input);
    tunnelCloseAfterInput(wire, l, true);
    return kInputReady;
}

static void testCompetingClose(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        rtmp_peer_fixture_t fixture;
        node_t              metadata;
        const bool          server = mode == 1;
        (server ? startServer : startClient)(&fixture, &metadata);
        est_fixture_t *f    = &fixture.flow;
        tunnel_t      *app  = server ? f->next : f->prev;
        tunnel_t      *wire = server ? f->prev : f->next;
        if (mode == 2)
        {
            /* The carrier closes inside the final write, before the pump yields. */
            f->on_est        = writeAndCloseOnEst;
            wire->fnPayloadU = closeAfterWireWrite;
            tunnelPrevDownstreamEst(wire, f->line);
        }
        else
        {
            tunnel_drain_t write = {0};
            twfRequire(tunnelRetainDrain(wire, f->line, &write), "could not arm the wire's write wake");
            parkApplicationByte(f, server, "A");
            tunnelHoldPressure(app, f->line, server);
            discard wloopProcessEvents(f->env.loop, 0);
            twfRequire(tunnelReceiverPayloadPending(wire, f->line, ! server), "wire did not retain the first write");

            /* Withdraw the read hold after both edges seal. Only the wire
             * can drain the write it already accepted. */
            wloopEnterOperation();
            tunnelCloseAfterInput(wire, f->line, ! server);
            (server ? nextFinish : ownerFinish)(f, f->line);
            wloopLeaveOperation(f->env.loop);
            twfRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &wire_gate),
                       "RTMP canceled the wire's write wake");
        }
        bool progress;
        do
        {
            twfRequire(rtmpPeerStep(fixture.peer, 1, &progress), "peer rejected final carrier data");
        } while (progress);
        uint8_t byte;
        twfRequire(! lineIsAlive(f->line) && ! f->line->aborting && f->up_finish_count == ! server &&
                       f->down_finish_count == server && rtmpSessionTakePlain(fixture.peer->session, &byte, 1) == 1 &&
                       byte == 'A' && ! rtmpSessionPeekPlain(fixture.peer->session),
                   "competing closes lost the accepted byte or reflected Finish");
        rtmpPeerDestroy(fixture.peer);
        destroyFixture(f, &metadata);
    }
}

static void testDeferredSendCredit(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startServer(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    for (unsigned i = 0; i < 8; ++i)
        sendReverseBlock(f);
    twfRequire(twfComponentTimers(f->env.loop) == 1, "peer window did not stall the final block");
    nextFinish(f, f->line);
    twfRequire(tunnelFinishIsDeferred(f->node, f->line) && ! f->down_finish_count,
               "deferred service lost its stalled block");
    exchangeWithPeer(&fixture, tunnelUpstreamPayload);
    uint8_t bytes[16384];
    size_t  received = 0;
    bool    progress;
    do
    {
        twfRequire(rtmpPeerStep(fixture.peer, 1, &progress), "peer rejected a final credit-limited write");
        size_t length;
        while ((length = rtmpSessionTakePlain(fixture.peer->session, bytes, sizeof(bytes))) != 0)
            received += length;
    } while (progress);
    twfRequire(! lineIsAlive(f->line) && ! f->up_finish_count && f->down_finish_count == 1 && received == 8 * 32768,
               "credit did not release all output before Finish");
    rtmpPeerDestroy(fixture.peer);
    destroyFixture(f, &metadata);
}

static void testCarrierPauseDuringRefill(void)
{
    rtmp_peer_fixture_t fixture;
    node_t              metadata;
    startClient(&fixture, &metadata);
    est_fixture_t *f = &fixture.flow;
    tunnelHoldPressure(f->prev, f->line, false);
    /* Each refill takes two pump steps (encode, send). The dispatcher
     * can yield between refills while the same 64-step pump budget is
     * in use. Stop on the first credit stall, before its continuation. */
    twfOpenReader(&refilling_reader, f->prev, f->line, true, refill);
    replenish_size          = sizeof(replenish_block);
    replenish_remaining     = 32;
    replenish_requests_stop = false;
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, replenish_block, 1));
    for (unsigned turn = 0; turn < 32 && ! twfComponentTimers(f->env.loop); ++turn)
        discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && replenish_remaining == 0 && ! list_empty(&f->env.loop->deferred) &&
                   twfComponentTimers(f->env.loop) == 1 && ! producerHeld(f, false),
               "carrier did not reopen for the missing ACK before yielding");

    /* The ACK covers the old tail and every refill. The consumer still needs carrier reads paused. */
    replenish_size      = 1;
    replenish_remaining = 100;
    deliverPeerAck(&fixture, tunnelDownstreamPayload);
    discard wloopProcessEvents(f->env.loop, 0);
    twfRequire(lineIsAlive(f->line) && replenish_remaining > 0 && replenish_remaining < 100,
               "the application did not refill the recovering sender across pump turns");
    twfRequire(producerHeld(f, false), "fresh writes inherited the old tail's ACK read permission");
    ownerFinish(f, f->line);
    rtmpPeerDestroy(fixture.peer);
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
    twfRequire(twfComponentTimers(f->env.loop) == (unsigned) refresh && producerHeld(f, false) == refresh,
               "initial send deadline and producer hold disagree with available credit");

    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, first, first_len));
    twfRequire(f->up_len > 0 && f->up_len < 100 && ! list_empty(&f->env.loop->deferred),
               "the receive batch did not yield with retained records");
    if (refresh)
        deliverPeerAck(&fixture, tunnelUpstreamPayload);
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, next, next_len));
    if (! refresh)
    {
        tunnelHoldPressure(f->next, f->line, true);
        sendReverseBlock(f);
        twfRequire(producerHeld(f, false) && twfComponentTimers(f->env.loop) == 0,
                   "the pending pump did not retain the last reverse block before its first deadline");
    }

    const size_t before = f->up_len;
    wloopBeginQuiesce(f->env.loop);
    tunnelDispatchQuiesce(&f->env.worker);
    wloopQuiesceNormalWork(f->env.loop);
    tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, last, last_len));
    twfRequire(lineIsAlive(f->line) && f->up_finish_count == 0 && f->down_finish_count == 0 &&
                   twfComponentTimers(f->env.loop) == 0,
               "send-deadline scheduling during quiescence closed the line or armed a timer");
    if (expire)
    {
        now_us += UINT64_C(30001000);
        tunnelReleaseUpstreamInput(f->next, f->line);
    }
    tunnelDispatchDrain(&f->env.worker);
    if (lineIsAlive(f->line))
        ownerFinish(f, f->line);
    twfRequire(! lineIsAlive(f->line) && f->line->aborting && f->up_len == before && ! f->up_finish_count &&
                   ! f->down_finish_count && list_empty(&f->env.loop->deferred),
               "quiescence resumed a writer or sent an orderly marker");
    rtmpPeerDestroy(fixture.peer);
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
    checkReceiveClose(true, kEofBehindGate, false);
    checkReceiveClose(false, kEofBehindGate, false);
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
    TEST_RUN_CASE(testClientStartupLimits);
    TEST_RUN_CASE(testSetupRefusal);
    TEST_RUN_CASE(testDeferredStartup);
    TEST_RUN_CASE(testClientBatchesDefaultBlock);
    TEST_RUN_CASE(testLastWireWritePressure);
    TEST_RUN_CASE(testLastWireWriteEOF);
    TEST_RUN_CASE(testBlockedWire);
    TEST_RUN_CASE(testApplicationFinishBeforePump);
    TEST_RUN_CASE(testReplenishingProducerYields);
    TEST_RUN_CASE(testQueuedFailureDuringPump);
    TEST_RUN_CASE(testClientApplicationPause);
    TEST_RUN_CASE(testResumeRevokedDuringBatch);
    TEST_RUN_CASE(testHighWaterDuringFeedback);
    TEST_RUN_CASE(testClientFinishFromEst);
    TEST_RUN_CASE(testClientFinishFromCarrierPayload);
    TEST_RUN_CASE(testServerDelayedInit);
    TEST_RUN_CASE(testServerSynchronousBackend);
    TEST_RUN_CASE(testServerRequestBeforeBackendEst);
    TEST_RUN_CASE(testServerFinishFromBackendInit);
    TEST_RUN_CASE(testServerSendDeadline);
    TEST_RUN_CASE(testSendDeadlineDuringReceive);
    TEST_RUN_CASE(testCarrierPressureAcrossReverseWrites);
    TEST_RUN_CASE(testFullHandoffAcrossCreditWindows);
    TEST_RUN_CASE(testCreditBeforeApplicationFinish);
    TEST_RUN_CASE(testCompetingClose);
    TEST_RUN_CASE(testSetupDeadlineAfterCarrierEOF);
    TEST_RUN_CASE(testSendDeadlineAfterCarrierEOF);
    TEST_RUN_CASE(testDeferredSendCredit);
    TEST_RUN_CASE(testCarrierPauseDuringRefill);
    TEST_RUN_CASE(testDecodedTailBeforeClose);
    TEST_RUN_CASE(testReceiveRecordBoundary);
    TEST_RUN_CASE(testPeerCloseAtPumpLimit);
    TEST_RUN_CASE(testCarrierFinishBeforeDeferredPump);
    TEST_RUN_CASE(testFinalCarrierPayloadsDuringQuiescence);
    TEST_RUN_CASE(testQuiescedSendDeadline);
    return 0;
}
