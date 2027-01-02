/* Actual QUIC node constructors and registered callbacks: repeated Est/flow and eager data during Init,
 * managed close from Init/Est/wire/pressure, directional Finish, carrier
 * datagram bounds, byte/empty-entry admission, direct constructor string validation and
 * owner-worker quiescence/drain, split-line ownership, pre-readiness Finish,
 * bounded reliable close and peer Finish, including live slow readers.
 * Real engine, independent borrowed and owned normal lines, tracked buffers and
 * exact creator/reference cleanup.
 * CTest: waterwall.quic_node_unit, Debug and optimized Release/no-LTO. */

#include "net/tunnel_dispatch.h"
#include "net/tunnel_flow_advanced.h"
#include "quic_common.h"
#include "runtime.h"

#if QUIC_TEST_HAS_CLIENT
#include "QuicClient/interface.h"
#endif
#if QUIC_TEST_HAS_SERVER
#include "QuicServer/interface.h"
#endif
#if QUIC_TEST_HAS_UDP_CONNECTOR
#include "fixtures/protocols/udp_carrier.h"
#endif

#include "fixtures/controlled_clock.h"
#include "fixtures/protocols/protocol_est_ordering_fixture.h"
#include "fixtures/protocols/session_reader.h"
#include "fixtures/worker_shutdown.h"

static twf_payload_gate_t reply_gate;
static bool               park_next_reply;
static unsigned retries;
static line_t  *owned_line;
static bool     previous_finished;
static bool     next_finished;

static bool fixtureIsClient(est_fixture_t *f)
{
    return tunnelGetNode(f->node)->layer_group_next_node == kNodeLayer4Datagram;
}

static line_t *applicationLine(est_fixture_t *f)
{
    return fixtureIsClient(f) ? f->line : owned_line;
}

static line_t *carrierLine(est_fixture_t *f)
{
    return fixtureIsClient(f) ? owned_line : f->line;
}

static void requireCallbackSide(tunnel_t *t, line_t *l)
{
    est_fixture_t *f        = estContext(t);
    bool           previous = t == f->prev;
    twfRequire(l == (previous ? f->line : owned_line), "QUIC callback crossed its exact line boundary");
    twfRequire(! (previous ? previous_finished : next_finished), "QUIC callback reflected toward a finished side");
    twfRequire(lineIsAlive(l), "QUIC callback reached a logically dead line");
}

static void fixtureInit(tunnel_t *t, line_t *l)
{
    est_fixture_t *f = estContext(t);
    twfRequire(owned_line == NULL && l != f->line, "QUIC reused the borrowed line for next Init");
    owned_line = l;
    lineRef(l); /* Observe exact owner death after terminal dispatch. */
    twfRequire(lineGetWID(l) == lineGetWID(f->line), "QUIC companion line changed worker");
    quic_context_t *context = quicGetContext(f->node, l);
    twfRequire(context != NULL && context == quicGetContext(f->node, f->line) &&
                   (fixtureIsClient(f) || ww_quic_engine_ready(context->engine)),
               "QUIC companion Init preceded publication or authenticated service readiness");
    estInit(t, l);
}

static void fixtureEst(tunnel_t *t, line_t *l)
{
    requireCallbackSide(t, l);
    estEst(t, l);
}

static input_result_t fixturePayload(tunnel_t *t, line_t *l, input_t *input)
{
    requireCallbackSide(t, l);
    if (park_next_reply)
    {
        park_next_reply = false;
        return twfParkCurrentWrite(&reply_gate, t, l, t == estContext(t)->next, input);
    }
    estPayload(t, l, input);
    return kInputReady;
}

static bool applicationHeld(est_fixture_t *f)
{
    const bool client = fixtureIsClient(f);
    return tunnelConsumerPaused(client ? f->prev : f->next, applicationLine(f), client);
}

static void fixtureFinish(tunnel_t *t, line_t *l)
{
    requireCallbackSide(t, l);
    est_fixture_t *f = estContext(t);
    twfRequireLineStateZeroed(l, f->node, "QUIC notified Finish before detaching exact-line state");
    if (t == f->next)
    {
        next_finished = true;
        ++f->up_finish_count;
    }
    else
    {
        previous_finished = true;
        ++f->down_finish_count;
    }
}

static void fixtureFatal(void)
{
    abortProgramNow(1);
}

static input_result_t discardWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buffer = inputTake(input);
    requireCallbackSide(t, l);
    est_fixture_t *f        = estContext(t);
    bool           upstream = t == f->next;
    size_t        *count    = upstream ? &f->up_len : &f->down_len;
    *count += sbufGetLength(buffer);
    lineReuseBuffer(l, buffer);
    est_inject_fn inject = upstream ? f->on_up : f->on_down;
    if (inject != NULL)
    {
        if (upstream)
            f->on_up = NULL;
        else
            f->on_down = NULL;
        inject(f, l);
    }
    return kInputReady;
}

enum
{
    kPeerReceiveWindow = 16384,
    kHeldReplyBytes    = kPeerReceiveWindow * 3 / 2,
    kPeerMaxBuffers    = 64
};

static ww_quic_settings_t settingsForRole(bool client)
{
    return (ww_quic_settings_t) {.is_client              = client,
                                 .verify                 = true,
                                 .protocol               = "h3",
                                 .sni                    = "tls.integration.test",
                                 .ca_file                = QUIC_TEST_CERT,
                                 .cert_file              = QUIC_TEST_CERT,
                                 .key_file               = QUIC_TEST_KEY,
                                 .handshake_timeout_ms   = 1000,
                                 .idle_timeout_ms        = 2000,
                                 .close_drain_timeout_ms = 300,
                                 .max_packet_size        = 1350,
                                 .max_buffered_bytes     = 65536,
                                 .max_buffered_buffers   = kPeerMaxBuffers,
                                 .receive_window_bytes   = kPeerReceiveWindow,
                                 .allocate               = memoryAllocate,
                                 .deallocate             = memoryFree,
                                 .fatal                  = fixtureFatal};
}

static bool roleEnabled(bool client)
{
    return client ? QUIC_TEST_HAS_CLIENT : QUIC_TEST_HAS_SERVER;
}

static void relayInit(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
    tunnelMakeTransparent(t, line);
}

static void setupQuicPath(est_fixture_t *f, bool client, uint32_t max_bytes, uint32_t max_buffers, tunnel_t **relay)
{
    estFixtureBegin(f);
    owned_line        = NULL;
    previous_finished = next_finished = false;

    node_t *metadata = memoryAllocateZero(sizeof(*metadata));
#if QUIC_TEST_HAS_CLIENT
    if (client)
    {
        *metadata = nodeQuicClientGet();
    }
#endif
#if QUIC_TEST_HAS_SERVER
    if (! client)
    {
        *metadata = nodeQuicServerGet();
    }
#endif
    twfRequire(metadata->createHandle != NULL, "QUIC fixture requested a disabled node");
    twfRequire(metadata->layer_group == kNodeLayer4 &&
                   metadata->layer_group_prev_node == (client ? kNodeLayer4Stream : kNodeLayer4Datagram) &&
                   metadata->layer_group_next_node == (client ? kNodeLayer4Datagram : kNodeLayer4Stream) &&
                   (metadata->flags & kNodeFlagBlocksSplice) != 0 && metadata->required_padding_left == 0,
               "QUIC node metadata changed its layer, adjacency, splice or padding contract");
    cJSON *json = metadata->node_settings_json = cJSON_CreateObject();
    cJSON_AddStringToObject(json, "protocol", "h3");
    cJSON_AddNumberToObject(json, "handshake-timeout-ms", 1000);
    cJSON_AddNumberToObject(json, "idle-timeout-ms", 2000);
    cJSON_AddNumberToObject(json, "close-drain-timeout-ms", 300);
    cJSON_AddNumberToObject(json, "max-packet-size", 1350);
    cJSON_AddNumberToObject(json, "max-buffered-bytes", max_bytes);
    cJSON_AddNumberToObject(json, "max-buffered-buffers", max_buffers);
    cJSON_AddNumberToObject(json, "receive-window-bytes", kPeerReceiveWindow);
    if (client)
    {
        cJSON_AddStringToObject(json, "sni", "tls.integration.test");
        cJSON_AddStringToObject(json, "ca-file", QUIC_TEST_CERT);
        cJSON_AddBoolToObject(json, "verify", true);
    }
    else
    {
        cJSON_AddStringToObject(json, "cert-file", QUIC_TEST_CERT);
        cJSON_AddStringToObject(json, "key-file", QUIC_TEST_KEY);
    }

    tunnel_t *node = metadata->createHandle(metadata);
    twfRequire(node != NULL, "QUIC production constructor rejected valid fixture settings");
    if (relay)
    {
        // Model the transparent resolver between QUIC and a TCP adapter.
        f->prev = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
        f->node = node;
        f->next = tunnelCreate(NULL, sizeof(est_fixture_t *), 0);
        *relay  = tunnelCreate(NULL, 0, 0);
        twfRequire(f->prev && f->next && *relay, "could not create QUIC relay fixture");
        (*relay)->fnInitU                           = relayInit;
        *(est_fixture_t **) tunnelGetState(f->prev) = f;
        *(est_fixture_t **) tunnelGetState(f->next) = f;
        tunnel_t *path[] = {f->prev, client ? *relay : node, client ? node : *relay, f->next};
        for (size_t i = 1; i < ARRAY_SIZE(path); ++i)
            tunnelBind(path[i - 1], path[i]);
        f->chain = twfChainCreate(path, ARRAY_SIZE(path), false);
        f->line  = twfObservedLine(f->prev);
    }
    else
        estFixtureBindNode(f, node);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f->line), client ? IP_PROTO_TCP : IP_PROTO_UDP);
    f->next->fnInitU        = fixtureInit;
    f->prev->fnEstD         = fixtureEst;
    f->prev->fnPayloadD = f->next->fnPayloadU = fixturePayload;
    f->prev->fnFinishD = f->next->fnFinishU = fixtureFinish;
    if (client)
    {
        f->next->fnPayloadU = discardWire;
    }
    else
    {
        f->prev->fnPayloadD = discardWire;
    }
    retries = 0;
}

static void setupQuicWithBudget(est_fixture_t *f, bool client, uint32_t max_bytes, uint32_t max_buffers)
{
    setupQuicPath(f, client, max_bytes, max_buffers, NULL);
}

static void setupQuic(est_fixture_t *f, bool client)
{
    setupQuicWithBudget(f, client, 65536, 8);
}

static void requireSettled(est_fixture_t *f)
{
    quic_tstate_t *state = tunnelGetState(f->node);
    twfRequireLineStateZeroed(f->line, f->node, "QUIC retired line state was not zeroed");
    if (owned_line != NULL)
    {
        twfRequireLineStateZeroed(owned_line, f->node, "QUIC retired owned line state was not zeroed");
        twfRequire(! lineIsAlive(owned_line), "QUIC retained an owned normal line after retirement");
    }
    twfRequire(state->workers[0].sessions == NULL, "QUIC retired context survived in borrowed registry");
    twfRequire(twfComponentTimers(f->env.loop) == 0, "QUIC retired context left an armed alarm");
}

static void destroyQuic(est_fixture_t *f)
{
    requireSettled(f);
    twfRequire(! lineIsAlive(f->line), "QUIC owner line remained logically alive");
    twfRequireEqualU32(twfLineRefCount(f->line), 1, "QUIC leaked a driver line reference");
    if (owned_line != NULL)
    {
        twfRequireEqualU32(twfLineRefCount(owned_line), 1, "QUIC leaked an owned-line reference");
        twfReleaseObservedLine(owned_line);
        owned_line = NULL;
    }
    twfRequire(((quic_tstate_t *) tunnelGetState(f->node))->workers[0].contexts == 0,
               "detached QUIC driver or slot survived teardown");
    estFixtureReleaseLines(f);
    tunnelDestroy(f->prev);
    node_t *metadata = tunnelGetNode(f->node);
    f->node->onDestroy(f->node, wwLifecycleProcessShutdown());
    cJSON_Delete(metadata->node_settings_json);
    memoryFree(metadata->type);
    memoryFree(metadata);
    tunnelDestroy(f->next);
    twfWorkerEnvTeardown(&f->env);
}

static void ownerFinish(est_fixture_t *f, line_t *l)
{
    twfRequire(l == f->line && ! previous_finished, "fixture owner finished the wrong line or finished twice");
    previous_finished = true;
    tunnelCloseFrom(f->prev, l);
    twfRequire(! lineCanStartWork(l, f->prev), "closed owner still admitted QUIC work");
}

static void nextFinish(est_fixture_t *f, line_t *l)
{
    twfRequire(l == owned_line && ! next_finished, "fixture next finished the wrong line or finished twice");
    next_finished = true;
    tunnelCloseFrom(f->next, l);
    twfRequire(! lineCanStartWork(l, f->next), "closed peer still admitted QUIC work");
}

static void requestCarrierClose(est_fixture_t *f)
{
    if (fixtureIsClient(f))
    {
        if (owned_line != NULL && lineIsAlive(owned_line))
            nextFinish(f, owned_line);
    }
    else if (lineIsAlive(f->line))
    {
        ownerFinish(f, f->line);
    }
}

static void abortCarrier(est_fixture_t *f)
{
    requestCarrierClose(f);
    requireSettled(f);
}

static void testQuicDefaults(void)
{
    const node_t         node = {0};
    quic_node_settings_t settings;
    twfRequire(quicReadCommonSettings(&node, &settings), "omitted QUIC settings failed validation");
    twfRequire(settings.engine.max_buffered_bytes == 8 * 1024 * 1024 &&
                   settings.engine.receive_window_bytes == 4 * 1024 * 1024,
               "unexpected default QUIC backlog or receive window");
}

static void testDirectConstructorStrings(void)
{
    const char *const invalid[] = {"{\"verbose\\u0000suffix\":false}", "{\"protocol\":\"h3\\u0000suffix\"}"};
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
        {
            continue;
        }
        est_fixture_t f;
        setupQuic(&f, client != 0);
        tunnelNextUpstreamInit(f.prev, f.line);
        node_t candidate    = *tunnelGetNode(f.node);
        candidate.node_json = NULL; /* No config loader or envelope supplies validation. */
        for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
        {
            cJSON *parsed = cJSON_Parse(invalid[i]);
            twfRequire(parsed != NULL, "direct constructor fixture failed permissive parsing");
            cJSON_AddStringToObject(parsed, "sni", "tls.integration.test");
            cJSON_AddStringToObject(parsed, "ca-file", QUIC_TEST_CERT);
            cJSON_AddStringToObject(parsed, "cert-file", QUIC_TEST_CERT);
            cJSON_AddStringToObject(parsed, "key-file", QUIC_TEST_KEY);
            cJSON *copy = cJSON_Duplicate(parsed, true);
            twfRequire(copy != NULL, "direct constructor settings duplication failed");
            candidate.node_settings_json = parsed;
            twfRequire(candidate.createHandle(&candidate) == NULL, "constructor accepted malformed parsed settings");
            candidate.node_settings_json = copy;
            twfRequire(candidate.createHandle(&candidate) == NULL, "constructor accepted malformed copied settings");
            cJSON_Delete(copy);
            cJSON_Delete(parsed);
        }
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

static void openForCallbacks(est_fixture_t *f);

static void eagerInit(est_fixture_t *f, line_t *l)
{
    if (fixtureIsClient(f))
    {
        tunnelNextUpstreamPayload(f->prev, f->line, estBytes(f->line, "A", 1));
    }
    else
    {
        tunnelPrevDownstreamPayload(f->next, l, estBytes(l, "server-first", 12));
    }
    twfRequire(f->up_len == 0 && f->down_len == 0, "QUIC output reentered its active Init driver");
    tunnelPrevDownstreamEst(f->next, l);
    tunnelPrevDownstreamEst(f->next, l);
}

static void testInitAndSignals(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
        {
            continue;
        }
        est_fixture_t f;
        setupQuic(&f, client != 0);
        f.on_init = eagerInit;
        openForCallbacks(&f);
        twfRequire(f.init_count == 1 && f.est_count == 2, "QUIC changed Init identity or suppressed repeated Est");
        twfRequire(lineIsAlive(f.line), "QUIC eager pre-readiness data closed the line");
        twfRequire(client ? f.up_len >= 1200 && f.down_len == 0 : f.up_len == 0 && f.down_len == 0,
                   "QUIC exposed unready plaintext or required Est before handshake output");
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelHoldPressure(f.prev, f.line, false);
            tunnelHoldPressure(f.next, owned_line, true);
            twfRequire(applicationHeld(&f) &&
                           ! tunnelConsumerPaused(client ? f.next : f.prev, carrierLine(&f), ! client),
                       "QUIC failed to hold the producer independently of carrier reads");
            tunnelReleaseDownstreamInput(f.prev, f.line);
            tunnelReleaseUpstreamInput(f.next, owned_line);
            twfRequire(! tunnelConsumerPaused(f.prev, f.line, true) &&
                           ! tunnelConsumerPaused(f.next, owned_line, false),
                       "QUIC retained a released hold");
        }
        abortCarrier(&f);
        twfRequire(client ? f.up_finish_count == 0 && f.down_finish_count == 1
                          : f.up_finish_count == 1 && f.down_finish_count == 0,
                   "QUIC reflected carrier Finish");
        destroyQuic(&f);
    }
#if QUIC_TEST_HAS_CLIENT
    est_fixture_t f;
    setupQuic(&f, true);
    openForCallbacks(&f);
    twfRequire(f.est_count == 0 && f.up_len >= 1200, "QUIC handshake output incorrectly requires transport Est");
    abortCarrier(&f);
    destroyQuic(&f);
#endif
}

static void checkSplitLineContextAtInit(est_fixture_t *f, line_t *l)
{
    const bool               client   = fixtureIsClient(f);
    const address_context_t *original = lineGetDestinationAddressContext(f->line);
    const address_context_t *copied   = lineGetDestinationAddressContext(l);
    twfRequire(lineGetSourceAddressContext(l)->port == 12345 && copied->port == 443 &&
                   strcmp(copied->domain, "fixture.example") == 0 && copied->domain != original->domain &&
                   copied->detected_protocols == kAddressContextProtocolTls,
               "split QUIC line lost endpoint identity or aliased owned domain memory");
    twfRequire(addresscontextDestinationIsPinned(original) && addresscontextIsResolverDns(original),
               "QUIC handoff cleared the borrowed line's resolver metadata");
    twfRequire(addresscontextDestinationIsPinned(copied) == ! client && addresscontextIsResolverDns(copied) == ! client,
               "QUIC handed the wrong resolver metadata to the companion Init");
    const address_context_t *source = lineGetSourceAddressContext(l);
    twfRequire(copied->proto_udp == client && copied->proto_tcp == ! client && source->proto_udp == client &&
                   source->proto_tcp == ! client,
               "split QUIC line copied the wrong transport protocol");
#if QUIC_TEST_HAS_UDP_CONNECTOR
    if (client)
        twfCheckConfiguredUdpPeer(l, 12346);
#endif
}

static void testSplitLineContexts(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned peer_shutdown = 0; peer_shutdown < 2; ++peer_shutdown)
        {
            est_fixture_t f;
            setupQuic(&f, client != 0);
            twfRequire(addresscontextSetIpAddressPortProtocol(
                           lineGetSourceAddressContext(f.line), "127.0.0.2", 12345, IP_PROTO_TCP),
                       "source fixture address failed");
            address_context_t *destination = lineGetDestinationAddressContext(f.line);
            addresscontextDomainSetByString(destination, "fixture.example");
            addresscontextSetPort(destination, 443);
            addresscontextSetOnlyProtocol(destination, client ? IP_PROTO_TCP : IP_PROTO_UDP);
            destination->detected_protocols = kAddressContextProtocolTls;
            addresscontextSetDestinationPinned(destination, true);
            addresscontextSetResolverDns(destination, true);
            lineGetRoutingContext(f.line)->local_listener_port = 8443;
            lineGetRoutingContext(f.line)->peer_source_port    = 23456;
            lineAddAuthenticatedCredentials(f.line, "fixture-user", "fixture-secret");
            lineMarkFallback(f.line);
            if (peer_shutdown)
                lineMarkPeerWriteShutdown(f.line);
            linePreferOrdinaryReadUpstream(f.line);
            linePreferOrdinaryReadDownstream(f.line);
            f.on_init = checkSplitLineContextAtInit;
            openForCallbacks(&f);
            twfRequire(addresscontextDestinationIsPinned(destination) && addresscontextIsResolverDns(destination) &&
                           destination->port == 443 && destination->proto_tcp == (client != 0) &&
                           destination->proto_udp == (client == 0) &&
                           strcmp(destination->domain, "fixture.example") == 0,
                       "QUIC carrier preparation changed the borrowed routing context");
            twfRequire(lineGetRoutingContext(owned_line)->local_listener_port == 8443 &&
                           lineGetRoutingContext(owned_line)->peer_source_port == 23456 &&
                           lineGetUserAuthCount(owned_line) == 1 &&
                           strcmp(lineGetAuthenticatedUsername(owned_line), "fixture-user") == 0 &&
                           strcmp(lineGetAuthenticatedPassword(owned_line), "fixture-secret") == 0 &&
                           lineIsFallback(owned_line) && linePrefersOrdinaryReadUpstream(owned_line) &&
                           linePrefersOrdinaryReadDownstream(owned_line),
                       "split QUIC line lost routing, authentication, fallback or read-preference context");
            twfRequire(lineHasPeerWriteShutdown(owned_line) == peer_shutdown &&
                           lineHasPeerWriteShutdown(f.line) == peer_shutdown,
                       "split QUIC line changed the fallback peer write-shutdown marker");
            abortCarrier(&f);
            destroyQuic(&f);
        }
    }
}

static void emitEst(est_fixture_t *f, line_t *l)
{
    twfRequire(l == owned_line && ! next_finished, "fixture next established the wrong line");
    tunnelPrevDownstreamEst(f->next, l);
}

#if QUIC_TEST_HAS_CLIENT
static void testWireFinishReentry(void)
{
    for (unsigned previous = 0; previous < 2; ++previous)
    {
        est_fixture_t f;
        setupQuic(&f, true);
        /* The carrier receiver can close its line or relay readiness to the
         * application owner, which can close its own line in response. */
        f.on_up  = previous ? emitEst : nextFinish;
        f.on_est = previous ? ownerFinish : NULL;
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(! lineIsAlive(f.line), "QUIC Finish retained its owner's line");
        twfRequire(f.down_finish_count == (previous ? 0U : 1U) && f.up_finish_count == 0 && f.est_count == previous &&
                       lineIsAlive(owned_line) == (previous != 0),
                   "QUIC reflected wire-triggered Finish or mixed line lifetimes");
        twfRequire(f.up_len >= 1200, "QUIC fixture did not close during the initial carrier write");
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

static void finishFromPressure(tunnel_t *t, line_t *l)
{
    twfRequire(tunnelConsumerPaused(t, l, true), "QUIC close injection lacked actual pressure");
    requireCallbackSide(t, l);
    est_fixture_t *f = estContext(t);
    ++f->pause_count;
    ownerFinish(f, l);
}

static void testPressureReentry(void)
{
    est_fixture_t f;
    setupQuic(&f, true);
    tunnelNextUpstreamInit(f.prev, f.line);
    f.prev->onProtocolProgress = finishFromPressure;
    twfRequire(tunnelNotifyPressure(f.prev, f.line, true, false), "failed to schedule producer close");
    uint8_t data[50000] = {0};
    tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, data, sizeof(data)));
    twfRequire(! lineIsAlive(f.line) && f.pause_count == 1 && f.up_finish_count == 0 && f.down_finish_count == 0,
               "QUIC pressure feedback reflected Finish or retained application state");
    abortCarrier(&f);
    destroyQuic(&f);
}
#endif

static void testInitFinishReentryBothRoles(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned previous = 0; previous < 2; ++previous)
        {
            est_fixture_t f;
            setupQuic(&f, client != 0);
            f.on_init = previous ? emitEst : nextFinish;
            f.on_est  = previous ? ownerFinish : NULL;
            openForCallbacks(&f);
            twfRequire(f.est_count == previous, "QUIC did not reach the closing endpoint from Init");
            bool application_finished = client == previous;
            if (application_finished)
            {
                twfRequire(! lineIsAlive(applicationLine(&f)) && lineIsAlive(carrierLine(&f)),
                           "Finish during Init mixed application and carrier lifetimes");
                twfRequire(f.up_finish_count == 0 && f.down_finish_count == 0,
                           "application Finish during Init prematurely finished its carrier");
            }
            else
            {
                twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(owned_line),
                           "carrier Finish during Init retained an exact owned line");
                twfRequire(client ? f.down_finish_count == 1 && f.up_finish_count == 0
                                  : f.up_finish_count == 1 && f.down_finish_count == 0,
                           "carrier Finish during Init reflected toward its sender");
            }
            abortCarrier(&f);
            destroyQuic(&f);
        }
    }
}

enum
{
    kStartupEstCount = 2 * kTunnelDispatchQuantum + 1
};

static void queueStartupSignals(est_fixture_t *f, line_t *l)
{
    for (unsigned i = 0; i < kStartupEstCount; ++i)
        tunnelPrevDownstreamEst(f->next, l);
    twfRequire(lineCanStartWork(l, f->node) && f->est_count == 0, "queued Est interrupted companion Init");
}

static void testBackloggedStartup(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupQuic(&f, client != 0);
        f.on_init = queueStartupSignals;
        openForCallbacks(&f);
        twfRequire(wloopDeferPending(&f.env.worker.dispatch.wake), "startup feedback did not span a dispatch turn");
        /* Each Est traverses the companion and then the original line. */
        const unsigned turns = 2 * kStartupEstCount / kTunnelDispatchQuantum + 2;
        for (unsigned i = 0; i < turns && wloopDeferPending(&f.env.worker.dispatch.wake); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(f.est_count == kStartupEstCount && f.init_count == 1 && ! f.up_finish_count &&
                       ! f.down_finish_count && lineCanStartWork(f.line, f.node) &&
                       lineCanStartWork(owned_line, f.node) && ! wloopDeferPending(&f.env.worker.dispatch.wake),
                   "repeated Est during startup lost feedback or closed a QUIC participant");
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

static void loseCarrierWithPendingInput(est_fixture_t *f, line_t *carrier)
{
    twfRequire(carrier == carrierLine(f), "fixture lost the wrong QUIC carrier");
    requestCarrierClose(f);
    /* A separate application producer can already have work in flight.
     * The carrier's Finish will retire the session before those callbacks
     * reach the application slot, whose cleanup queues behind them. */
    line_t *app = applicationLine(f);
    twfRequire(lineCanStartWork(app, f->node), "carrier close interrupted the active wire callback");
    if (fixtureIsClient(f))
    {
        tunnelNextUpstreamPayload(f->prev, app, estBytes(app, "late", 4));
        tunnelHoldPressure(f->prev, app, false);
        tunnelReleaseDownstreamInput(f->prev, app);
    }
    else
    {
        tunnelPrevDownstreamPayload(f->next, app, estBytes(app, "late", 4));
        tunnelPrevDownstreamEst(f->next, app);
        tunnelHoldPressure(f->next, app, true);
        tunnelReleaseUpstreamInput(f->next, app);
    }
}

static void testPendingInputAfterCarrierLoss(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupQuic(&f, client != 0);
        f.on_init = client ? loseCarrierWithPendingInput : emitEst;
        f.on_est  = client ? NULL : loseCarrierWithPendingInput;
        openForCallbacks(&f);
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(owned_line) && f.init_count == 1 && f.est_count == ! client &&
                       f.down_finish_count == client && f.up_finish_count == ! client && f.up_len == 0 &&
                       f.down_len == 0,
                   "detached QUIC input reached a peer or caused a second Finish");
        destroyQuic(&f);
    }
}

static void testApplicationBudgets(void)
{
    if (! roleEnabled(true))
        return;
    for (unsigned empty_entries = 0; empty_entries < 2; ++empty_entries)
    {
        est_fixture_t f;
        /* Four entries put the pending marker at the exact high-water
         * boundary. The first excessive input reaches hard admission. */
        setupQuicWithBudget(&f, true, 65536, empty_entries ? 4 : 8);
        tunnelNextUpstreamInit(f.prev, f.line);
        if (! empty_entries)
        {
            uint8_t data[65536] = {0};
            /* Opening marker has reserved credit before a full eager payload. */
            tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, data, sizeof(data)));
        }
        else
        {
            /* One entry is independently reserved for the opening marker. */
            for (unsigned i = 0; i < 4; ++i)
            {
                twfRequire(lineIsAlive(f.line), "QUIC empty-entry budget failed before its configured bound");
                tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "", 0));
            }
        }
        twfRequire(! lineIsAlive(f.line) && f.line->aborting && f.up_finish_count == 1 && f.down_finish_count == 0,
                   "QUIC application hard refusal did not close both admitted sides");
        destroyQuic(&f);
    }
}

static void testOpeningMarkerCharge(void)
{
    if (! roleEnabled(true))
        return;

    /* Two one-byte reads plus the send ledger exactly fill twice this byte budget.
     * The pending marker needs one more byte of allocation charge. */
    size_t read_charge;
    twfRequire(sbufTryComputeQueueCharge(65536, &read_charge), "invalid QUIC read buffer geometry");
    const uint32_t budget = (uint32_t) read_charge + 8 * WW_QUIC_SEND_DESCRIPTOR_CHARGE / 2;
    for (unsigned extra = 0; extra <= 1; ++extra)
    {
        est_fixture_t f;
        setupQuicWithBudget(&f, true, budget + extra, 8);
        tunnelNextUpstreamInit(f.prev, f.line);
        for (unsigned i = 0; i < 2; ++i)
        {
            twfRequire(lineIsAlive(f.line), "QUIC refused the first read before the charge limit");
            sbuf_t *buffer = twfTrackAcquired(sbufCreate(65536));
            sbufAppendBytesInPlace(buffer, "x", 1);
            tunnelNextUpstreamPayload(f.prev, f.line, buffer);
        }
        twfRequire(lineIsAlive(f.line) == (extra != 0), "QUIC miscounted the pending marker allocation");
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

static void deliverPeerPacket(est_fixture_t *f, sbuf_t *packet);

static quic_context_t *setupPumpBacklog(est_fixture_t *f, bool client)
{
    setupQuicWithBudget(f, client, 2 * 1024 * 1024, 1024);
    tunnelNextUpstreamInit(f->prev, f->line);
    quic_context_t *context = quicGetContext(f->node, f->line);
    /* Isolate the native driver quota. While the owner holds the driver,
     * normal carrier callbacks can admit datagrams but cannot run its pump. */
    twfRequire(quicEnter(context), "fixture could not reserve the QUIC driver");
    for (unsigned i = 0; i < 2 * kQuicPumpWork + 8; ++i)
        deliverPeerPacket(f, estBytes(carrierLine(f), "", 0));
    quicPump(context);
    quicLeave(context);
    twfRequire(bufferqueueGetEntryCount(&context->input) > kQuicPumpWork && ! list_empty(&f->env.loop->deferred) &&
                   twfComponentTimers(f->env.loop) == 1,
               "QUIC pump did not retain both a continuation and its handshake alarm");
    return context;
}

static void testPumpContinuation(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned finish_pending = 0; finish_pending < 2; ++finish_pending)
        {
            est_fixture_t   f;
            quic_context_t *context = setupPumpBacklog(&f, client != 0);
            const size_t    before  = bufferqueueGetEntryCount(&context->input);
            discard         wloopProcessEvents(f.env.loop, 0);
            const size_t    after = bufferqueueGetEntryCount(&context->input);
            twfRequire(after > 0 && after < before && before - after <= kQuicPumpWork &&
                           ! list_empty(&f.env.loop->deferred),
                       "QUIC did not resume one bounded batch on the next turn");
            if (! finish_pending)
            {
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(bufferqueueGetEntryCount(&context->input) == 0 && list_empty(&f.env.loop->deferred) &&
                               twfComponentTimers(f.env.loop) == 1,
                           "QUIC stranded input or lost its independent alarm after draining the batch");
            }
            abortCarrier(&f);
            twfRequire(list_empty(&f.env.loop->deferred), "QUIC carrier Finish left a runnable continuation");
            destroyQuic(&f);
        }
    }
}

static void testLinkedAlarmExpiry(void)
{
    if (! roleEnabled(true))
        return;
    est_fixture_t f;
    setupQuic(&f, true);
    tunnelNextUpstreamInit(f.prev, f.line);
    // The handshake has yet to complete. Seven writes cross the local
    // high water mark and the eighth keeps Finish on the application.
    for (unsigned i = 0; i < 8; ++i)
        tunnelNextUpstreamPayload(f.prev, f.line, estBytes(f.line, "x", 1));
    quic_context_t *context = quicGetContext(f.node, f.line);
    twfRequire(tunnelReceiverPayloadPending(f.node, f.line, true) && tunnelTimerReset(&context->alarm, 1),
               "expected a pending QUIC alarm with a blocked application");
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 25;
    ownerFinish(&f, f.line);
    GSTATE.line_close_timeout_ms = previous;
    twfSetTimeMS(twfCloseDeadlineMS(f.line));
    discard wloopProcessEvents(f.env.loop, 0);
    twfSetTimeMS(0);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! lineIsAlive(owned_line),
               "QUIC alarm rearmed after the application deadline");
    destroyQuic(&f);
}

static void testDeadlineRearm(void)
{
    if (! roleEnabled(false))
        return;

    /* A server awaiting an Initial has just the opening deadline. Trigger an
     * early wakeup so the pump must schedule the remainder of that deadline. */
    est_fixture_t f;
    setupQuic(&f, false);
    tunnelNextUpstreamInit(f.prev, f.line);
    quic_context_t *context  = quicGetContext(f.node, f.line);
    const uint64_t  deadline = ww_quic_engine_deadline(context->engine);
    const uint64_t  first    = weventGetId(context->alarm.timer);
    twfRequire(tunnelTimerReset(&context->alarm, 1), "could not advance the QUIC wakeup");
    wwSleepMS(3);
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(lineIsAlive(f.line) && tunnelWakeIsTimer(&context->alarm) &&
                   weventGetId(context->alarm.timer) != first && context->alarm.userdata == context &&
                   twfComponentTimers(f.env.loop) == 1 && ww_quic_engine_deadline(context->engine) == deadline,
               "QUIC did not replace the expired one-shot at the original deadline");
    abortCarrier(&f);
    destroyQuic(&f);
}

static void testQuiescenceBeforeOwnerDrain(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
        {
            continue;
        }
        est_fixture_t   f;
        quic_context_t *context = setupPumpBacklog(&f, client != 0);
        quic_tstate_t  *state   = tunnelGetState(f.node);
        twfRequire(twfComponentTimers(f.env.loop) == 1 && state->workers[0].sessions == context &&
                       tunnelWakeIsTimer(&context->alarm) && tunnelWakePending(&context->pump_deferred),
                   "QUIC active handshake has no owner alarm/registry entry");
        /* A local quiesce can precede the coordinator's request. */
        const size_t queued = bufferqueueGetEntryCount(&context->input);
        twfBeginWorkerQuiesce(&f.env.worker);
        deliverPeerPacket(&f, estBytes(carrierLine(&f), "", 0));
        twfRequire(lineIsAlive(f.line) && state->workers[0].sessions == context &&
                       twfComponentTimers(f.env.loop) == 0 && ! tunnelWakePending(&context->alarm) &&
                       ! tunnelWakePending(&context->pump_deferred) && list_empty(&f.env.loop->deferred) &&
                       bufferqueueGetEntryCount(&context->input) == queued,
                   "QUIC worker quiescence failed to detach wakeups from the live association");
        f.node->onQuiesceRequest(f.node);
        twfDrainWorkerDispatch(&f.env.worker);
        f.node->onWorkerStop(f.node, 0);
        twfRequire(! lineIsAlive(f.line) && (client ? ! lineIsAlive(owned_line) : ! owned_line) &&
                       ! f.up_finish_count && ! f.down_finish_count,
                   "QUIC worker drain did not finish both exact line lifecycles");
        destroyQuic(&f);
    }
}

static void testCarrierResourceEntries(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupQuic(&f, client != 0);
        tunnelNextUpstreamInit(f.prev, f.line);
        quic_context_t *context = quicGetContext(f.node, f.line);
        line_t         *carrier = carrierLine(&f);
        twfRequire(quicEnter(context), "fixture could not retain the QUIC driver");
        /* Stage several carrier arrivals before feeding input. Empty and
         * oversized datagrams still occupy queue slots until the driver drops them. */
        const uint8_t oversized[WW_QUIC_MAX_DATAGRAM + 1] = {0};
        deliverPeerPacket(&f, estBytes(carrier, oversized, sizeof(oversized)));
        for (unsigned i = 1; i < 8; ++i)
            deliverPeerPacket(&f, estBytes(carrier, "", 0));
        twfRequire(lineIsAlive(f.line) && bufferqueueGetEntryCount(&context->input) == 8,
                   "carrier queue refused configured entry equality");
        twfRequire(quicFeedCarrierDatagram(context) && quicFeedCarrierDatagram(context) &&
                       bufferqueueGetEntryCount(&context->input) == 6 && lineIsAlive(f.line),
                   "dropping an oversized and empty datagram did not settle both carrier entries");
        for (unsigned i = 0; i < 2; ++i)
            deliverPeerPacket(&f, estBytes(carrier, "", 0));
        twfRequire(lineIsAlive(f.line) && bufferqueueGetEntryCount(&context->input) == 8,
                   "carrier queue did not reuse released entries up to the configured limit");
        deliverPeerPacket(&f, estBytes(carrier, "", 0));
        twfRequire(! lineIsAlive(f.line) && f.up_finish_count == client && f.down_finish_count == ! client &&
                       (client ? f.line->aborting : ! owned_line),
                   "queued datagrams escaped the carrier entry limit");
        quicLeave(context);
        destroyQuic(&f);
    }
}

static void testCooperativeResourcePressure(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
        {
            continue;
        }
        for (unsigned allocation = 0; allocation < 2; ++allocation)
        {
            est_fixture_t f;
            setupQuicWithBudget(&f, client != 0, allocation ? 131072 : 65536, 8);
            openForCallbacks(&f);
            // Keep the native driver busy so a ready server retains each
            // application allocation until the admission count is sampled.
            quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
            twfRequire(quicEnter(context), "could not hold the native driver");
            unsigned count = 0;
            while (! applicationHeld(&f) && count < 8)
            {
                sbuf_t *buffer =
                    allocation ? bufferpoolGetLargeBuffer(lineGetBufferPool(f.line)) : estBytes(f.line, "x", 1);
                sbufSetLength(buffer, 1);
                *(uint8_t *) sbufGetMutablePtr(buffer) = 'x';
                if (client)
                {
                    tunnelNextUpstreamPayload(f.prev, f.line, buffer);
                }
                else
                {
                    tunnelPrevDownstreamPayload(f.next, owned_line, buffer);
                }
                ++count;
                twfRequire(lineIsAlive(f.line), "cooperative QUIC producer hit hard refusal before resource Pause");
            }
            twfRequire(applicationHeld(&f) && count == (allocation ? 3U : 7U),
                       "QUIC did not independently pause for retained allocation charge or entry count");
            quicLeave(context);
            abortCarrier(&f);
            destroyQuic(&f);
        }
    }
}

static void carrierSignal(est_fixture_t *f, bool client, bool pause)
{
    if (client)
    {
        (pause ? tunnelHoldPressure : tunnelReleaseInput)(f->next, owned_line, true);
    }
    else
    {
        (pause ? tunnelHoldPressure : tunnelReleaseInput)(f->prev, f->line, false);
    }
}

static void fillApplicationBacklog(est_fixture_t *f, bool client)
{
    /* Pause comes at three quarters of the 8 entries; the seventh still fits. */
    for (unsigned count = 0; count < 7; ++count)
    {
        sbuf_t *buffer = estBytes(f->line, "x", 1);
        if (client)
        {
            tunnelNextUpstreamPayload(f->prev, f->line, buffer);
        }
        else
        {
            tunnelPrevDownstreamPayload(f->next, owned_line, buffer);
        }
    }
    twfRequire(lineIsAlive(f->line), "cooperative QUIC producer hit hard refusal before resource Pause");
}

/* The application stays held while either the backlog or the carrier holds it. */
static void testCarrierFlowUnderPressure(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
        {
            continue;
        }
        est_fixture_t f;
        setupQuic(&f, client != 0);
        openForCallbacks(&f);
        carrierSignal(&f, client != 0, true);
        twfRequire(applicationHeld(&f), "QUIC did not apply the carrier hold");
        twfExerciseLinkedRelease(client ? f.next : f.prev, carrierLine(&f), client != 0);
        twfRequire(! applicationHeld(&f), "QUIC stranded application reads after a renewed carrier hold");
        tunnelHoldPressure(client ? f.prev : f.next, applicationLine(&f), ! client);
        twfExerciseLinkedRelease(client ? f.prev : f.next, applicationLine(&f), ! client);
        twfRequire(! tunnelConsumerPaused(client ? f.next : f.prev, carrierLine(&f), ! client),
                   "QUIC stranded carrier reads after a renewed application hold");
        fillApplicationBacklog(&f, client != 0);
        twfRequire(applicationHeld(&f), "QUIC did not pause for its own backlog");
        carrierSignal(&f, client != 0, true);
        carrierSignal(&f, client != 0, false);
        twfRequire(applicationHeld(&f), "carrier Resume released an application under pressure");
        abortCarrier(&f);
        destroyQuic(&f);

        setupQuic(&f, client != 0);
        openForCallbacks(&f);
        carrierSignal(&f, client != 0, true);
        twfRequire(applicationHeld(&f), "carrier Pause did not reach the application");
        fillApplicationBacklog(&f, client != 0);
        twfRequire(applicationHeld(&f), "backlog pressure paused an application the carrier already holds");
        carrierSignal(&f, client != 0, false);
        twfRequire(applicationHeld(&f), "carrier Resume released an application under pressure");
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

/* A real opposite-role engine supplies ACKs/FINs through the production node's
 * carrier callback. The wire FIFO preserves ownership until the next peer step.
 * Receivers can submit a final reply and Finish in the same callback. */
static struct
{
    ww_quic_config_t    *config;
    ww_quic_engine_t    *engine;
    buffer_queue_t       wire;
    uint8_t              bytes[kHeldReplyBytes];
    size_t               length;
    bool                 peer_fin;
    bool                 fin_sent;
    bool                 closed;
    bool                 abort_on_final_wire;
    bool                 hold_packets;
    unsigned             final_wire;
} peer;

static void finishApplication(est_fixture_t *f)
{
    if (fixtureIsClient(f))
        ownerFinish(f, f->line);
    else
        nextFinish(f, owned_line);
}

static bool applicationFinished(est_fixture_t *f)
{
    return fixtureIsClient(f) ? previous_finished : next_finished;
}

static input_result_t peerWire(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buffer = inputTake(input);
    requireCallbackSide(t, l);
    est_fixture_t *f = estContext(t);
    bufferqueuePushBack(&peer.wire, buffer);
    if (applicationFinished(f))
    {
        ++peer.final_wire;
        /* Signals on the draining carrier must skip the detached application. */
        if (fixtureIsClient(f))
        {
            tunnelPrevDownstreamEst(f->next, l);
            tunnelHoldPressure(f->next, l, true);
            tunnelReleaseUpstreamInput(f->next, l);
        }
        else
        {
            tunnelHoldPressure(f->prev, l, false);
            tunnelReleaseDownstreamInput(f->prev, l);
        }
        if (peer.abort_on_final_wire)
        {
            requestCarrierClose(f);
        }
    }
    return kInputReady;
}

static void initializePeer(est_fixture_t *f, bool client)
{
    memoryZero(&peer, sizeof(peer));
    bufferqueueInitEmpty(&peer.wire);
    ww_quic_settings_t settings   = settingsForRole(! client);
    char               error[512] = {0};
    peer.config                   = ww_quic_config_create(&settings, error, sizeof(error));
    twfRequire(peer.config != NULL, error);
    peer.engine = ww_quic_engine_create(peer.config);
    twfRequire(peer.engine != NULL, "peer engine allocation failed");
    if (client)
        f->next->fnPayloadU = peerWire;
    else
        f->prev->fnPayloadD = peerWire;
    twfRequire(ww_quic_engine_start(peer.engine), "peer engine startup failed");
    tunnelNextUpstreamInit(f->prev, f->line);
}

static void setupPeer(est_fixture_t *f, bool client)
{
    setupQuicWithBudget(f, client, 65536, kPeerMaxBuffers);
    initializePeer(f, client);
}

static sbuf_t *takePeerPacket(est_fixture_t *f, const ww_quic_event_t *event)
{
    line_t *carrier = carrierLine(f);
    sbuf_t *packet  = NULL;
    if (lineIsAlive(carrier) && quicGetContext(f->node, carrier) != NULL)
    {
        twfRequire(event->length <= WW_QUIC_MAX_DATAGRAM, "peer emitted an oversized datagram");
        packet = estBytes(carrier, event->data, event->length);
    }
    ww_quic_engine_consume(peer.engine, event);
    return packet;
}

static void deliverPeerPacket(est_fixture_t *f, sbuf_t *packet)
{
    line_t *carrier = carrierLine(f);
    if (fixtureIsClient(f))
        tunnelPrevDownstreamPayload(f->next, carrier, packet);
    else
        tunnelNextUpstreamPayload(f->prev, carrier, packet);
}

static void pumpPeer(est_fixture_t *f, bool inline_only)
{
    sbuf_t *buffer;
    while ((buffer = bufferqueuePopFront(&peer.wire)) != NULL)
    {
        if (! ww_quic_engine_closed(peer.engine))
        {
            const size_t length = sbufGetLength(buffer);
            twfRequire(length > 0 && length <= WW_QUIC_MAX_DATAGRAM, "QUIC node emitted an invalid carrier datagram");
            const bool accepted = ww_quic_engine_feed(peer.engine, sbufGetRawPtr(buffer), length);
            twfRequire(accepted || ww_quic_engine_closed(peer.engine), "peer rejected a live carrier packet");
        }
        bufferpoolReuseBuffer(f->env.pool, buffer);
    }
    if (! ww_quic_engine_closed(peer.engine))
        discard ww_quic_engine_tick(peer.engine);
    ww_quic_event_t event;
    while (ww_quic_engine_peek(peer.engine, &event))
    {
        if (event.type == WW_QUIC_EVENT_DATAGRAM)
        {
            if (peer.hold_packets)
                break;
            // An ACK can queue a response on this carrier. Keep later ACKs
            // at the peer if they would run after acknowledgeAndSignal returns.
            if (inline_only && ! tunnelDispatchCanStartBatch(carrierLine(f)))
                break;
            sbuf_t *packet = takePeerPacket(f, &event);
            if (packet != NULL)
                deliverPeerPacket(f, packet);
            continue;
        }
        if (event.type == WW_QUIC_EVENT_PLAINTEXT)
        {
            twfRequire(event.length <= sizeof(peer.bytes) - peer.length, "peer received excess application bytes");
            memoryCopy(peer.bytes + peer.length, event.data, event.length);
            peer.length += event.length;
        }
        else if (event.type == WW_QUIC_EVENT_PEER_FIN)
        {
            twfRequire(! peer.peer_fin, "peer FIN was published twice");
            peer.peer_fin = true;
        }
        else if (event.type == WW_QUIC_EVENT_CLOSED)
        {
            peer.closed = true;
        }
        ww_quic_engine_consume(peer.engine, &event);
    }
    if (peer.peer_fin && ! peer.fin_sent && ! ww_quic_engine_closed(peer.engine))
        peer.fin_sent = ww_quic_engine_finish(peer.engine);
    if (ww_quic_engine_peer_finished(peer.engine) && ww_quic_engine_finish_acked(peer.engine) &&
        ! ww_quic_engine_closing(peer.engine) && ! ww_quic_engine_closed(peer.engine))
        ww_quic_engine_begin_close(peer.engine);
}

/* Callback fixtures need no further traffic after the first validated
 * opening. Stop as soon as the service sees Init, even during a yield. */
static void openForCallbacks(est_fixture_t *f)
{
    if (fixtureIsClient(f))
    {
        tunnelNextUpstreamInit(f->prev, f->line);
        return;
    }
    initializePeer(f, false);
    twfRequire(! owned_line && ! f->init_count, "an unopened server initialized a service");
    const uint64_t deadline = ww_quic_now_us() + 1000000;
    while (! f->init_count && lineIsAlive(f->line) && ww_quic_now_us() < deadline)
    {
        pumpPeer(f, false);
        if (! f->init_count)
        {
            discard wloopProcessEvents(f->env.loop, 0);
            wwSleepMS(1);
        }
    }
    twfRequire(f->init_count == 1, "authenticated marker did not initialize exactly one service");
    f->prev->fnPayloadD = discardWire;
    bufferqueueDestroy(&peer.wire);
    ww_quic_engine_destroy(peer.engine);
    ww_quic_config_destroy(peer.config);
    peer.engine = NULL;
}

static void stepPeer(est_fixture_t *f)
{
    pumpPeer(f, false);
    discard wloopProcessEvents(f->env.loop, 0);
}

static void handshakePeer(est_fixture_t *f)
{
    uint64_t deadline = ww_quic_now_us() + 1000000;
    while (ww_quic_now_us() < deadline)
    {
        stepPeer(f);
        line_t *carrier = carrierLine(f);
        if (lineIsAlive(carrier))
        {
            quic_context_t *context = quicGetContext(f->node, carrier);
            if (context != NULL && ww_quic_engine_ready(context->engine) && ww_quic_engine_ready(peer.engine))
                return;
        }
        wwSleepMS(1);
    }
    twfRequire(false, "node and real peer never opened the application stream");
}

static void waitForRetirement(est_fixture_t *f)
{
    quic_tstate_t *state    = tunnelGetState(f->node);
    uint64_t       deadline = ww_quic_now_us() + 2000000;
    uint64_t       first_deadline = state->workers[0].sessions != NULL && state->workers[0].sessions->draining
                                        ? state->workers[0].sessions->drain_deadline_us
                                        : 0;
    while (state->workers[0].sessions != NULL && ww_quic_now_us() < deadline)
    {
        stepPeer(f);
        if (state->workers[0].sessions != NULL && state->workers[0].sessions->draining)
        {
            if (first_deadline == 0)
                first_deadline = state->workers[0].sessions->drain_deadline_us;
            twfRequire(state->workers[0].sessions->drain_deadline_us == first_deadline,
                       "handshake or later peer FIN extended the first close deadline");
        }
        wwSleepMS(1);
    }
    /* The final data event may already be staged on the peer when the node's
     * bounded closing interval ends. Consume it before checking exact bytes. */
    stepPeer(f);
    requireSettled(f);
}

static void destroyPeer(est_fixture_t *f)
{
    bufferqueueDestroy(&peer.wire);
    ww_quic_engine_destroy(peer.engine);
    ww_quic_config_destroy(peer.config);
    peer.engine = NULL;
    destroyQuic(f);
}

static void testCarrierAllocationCharge(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);

        /* Model a UDP receiver that always hands off a 128 KiB allocation.
         * Its header alone puts it over this node's 128 KiB charge limit. */
        peer.hold_packets = true;
        stepPeer(&f);
        peer.hold_packets = false;
        ww_quic_event_t event;
        twfRequire(ww_quic_engine_peek(peer.engine, &event) && event.type == WW_QUIC_EVENT_DATAGRAM,
                   "missing peer handshake datagram");
        sbuf_t *packet = twfTrackAcquired(sbufCreate(128 * 1024));
        sbufAppendBytesInPlace(packet, event.data, event.length);
        quic_context_t *context = quicGetContext(f.node, f.line);
        twfRequire(quicEnter(context), "fixture could not delay the QUIC driver");
        deliverPeerPacket(&f, packet);
        twfRequire(lineIsAlive(f.line), "large UDP allocation rejected a valid handshake datagram");
        const sbuf_t *queued = bufferqueueFront(&context->input);
        twfRequire(bufferqueueGetEntryCount(&context->input) == 1 && queued != NULL &&
                       sbufGetLength(queued) == event.length &&
                       memoryCompare(sbufGetRawPtr(queued), event.data, event.length) == 0 &&
                       bufferqueueGetCharge(&context->input) == sbufGetQueueCharge(queued) &&
                       sbufGetQueueCharge(queued) <= 128 * 1024,
                   "carrier compaction lost the datagram or charged the wrong allocation");
        ww_quic_engine_consume(peer.engine, &event);
        quicPump(context);
        quicLeave(context);
        handshakePeer(&f);

        /* An ordinary allocation that fits stays charged in full. Leave too
         * little room for even the smallest pooled copy of the next packet. */
        twfRequire(quicEnter(context), "fixture could not retain the QUIC driver");
        sbuf_t *first = twfTrackAcquired(sbufCreate(128 * 1024 - 256));
        sbufAppendBytesInPlace(first, "a", 1);
        const size_t charge = sbufGetQueueCharge(first);
        deliverPeerPacket(&f, first);
        twfRequire(lineIsAlive(f.line) && bufferqueueGetCharge(&context->input) == charge,
                   "QUIC replaced a carrier buffer that fit");
        deliverPeerPacket(&f, estBytes(carrierLine(&f), "b", 1));
        twfRequire(! lineIsAlive(f.line) && f.up_finish_count == client && f.down_finish_count == ! client &&
                       applicationLine(&f)->aborting,
                   "carrier compaction bypassed the hard charge limit");
        quicLeave(context);
        destroyPeer(&f);
    }
}

static void sendApplicationBuffer(est_fixture_t *f, sbuf_t *buffer)
{
    line_t *app = applicationLine(f);
    if (fixtureIsClient(f))
        tunnelNextUpstreamPayload(f->prev, app, buffer);
    else
        tunnelPrevDownstreamPayload(f->next, app, buffer);
}

static void sendApplicationBytes(est_fixture_t *f, const void *bytes, size_t length)
{
    sendApplicationBuffer(f, estBytes(applicationLine(f), bytes, length));
}

static void sendApplication(est_fixture_t *f, const char *bytes)
{
    sendApplicationBytes(f, bytes, strlen(bytes));
}

typedef struct ack_action
{
    est_fixture_t *fixture;
    bool           finish;
    bool           done;
} ack_action_t;

static void acknowledgeAndSignal(void *userdata)
{
    ack_action_t  *action = userdata;
    est_fixture_t *f      = action->fixture;
    pumpPeer(f, true);
    quic_context_t   *context = quicGetContext(f->node, carrierLine(f));
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    if (storage.send_entries * 2 < kPeerMaxBuffers)
    {
        /* The same outer callback receives ACKs and then carrier pressure
         * or application Finish. No new application read may slip through. */
        twfRequire(context->pressure && context->release_pressure && applicationHeld(f),
                   "QUIC released pressure inside the ACK callback");
        if (action->finish)
            finishApplication(f);
        else
            carrierSignal(f, fixtureIsClient(f), true);
        action->done = true;
    }
}

static void testParkedCarrier(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);
        handshakePeer(&f);
        line_t   *carrier  = carrierLine(&f);
        tunnel_t *receiver = client ? f.next : f.prev;
        twf_payload_gate_t gate     = {0};
        twfParkPayload(&gate, receiver, carrier, client);
        const uint8_t bytes[8192] = {23, 7};
        sendApplicationBytes(&f, bytes, sizeof(bytes));
        const uint64_t deadline = ww_quic_now_us() + 1000000;
        while (! tunnelPayloadPending(carrier, client != 0) && ww_quic_now_us() < deadline)
        {
            stepPeer(&f);
            wwSleepMS(1);
        }
        twfRequire(tunnelPayloadPending(carrier, client != 0) && ! tunnelDispatchHasRunnableEntries(carrier),
                   "QUIC did not park a datagram");
        twfReholdBeforeReplay(&gate);
        twfRequire(applicationHeld(&f), "QUIC released a producer before its carrier handoff");
        twfReleasePayload(&gate);
        while (peer.length < sizeof(bytes) && ww_quic_now_us() < deadline)
        {
            stepPeer(&f);
            wwSleepMS(1);
        }
        twfRequire(peer.length == sizeof(bytes) && memoryCompare(peer.bytes, bytes, sizeof(bytes)) == 0 &&
                       ! applicationHeld(&f),
                   "unblocked QUIC output stalled or changed stream order");
        abortCarrier(&f);
        destroyPeer(&f);
    }
}

static void testCarrierPauseWithAck(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned finish = 0; finish < 2; ++finish)
        {
            est_fixture_t f;
            setupPeer(&f, client != 0);
            handshakePeer(&f);
            const unsigned count = kPeerMaxBuffers * 3 / 4 + 1;
            for (unsigned n = 0; n < count; ++n)
                sendApplication(&f, "a");
            quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
            twfRequire(context->pressure && applicationHeld(&f), "unacknowledged chunks did not pause the application");
            sendApplication(&f, "b");
            twfRequire(tunnelReceiverPayloadPending(f.node, applicationLine(&f), client != 0),
                       "a later write bypassed QUIC's application input gate");
            const uint64_t deadline = ww_quic_now_us() + 1000000;
            ack_action_t   action   = {.fixture = &f, .finish = finish != 0};
            while (! action.done && ww_quic_now_us() < deadline)
            {
                wloop_deferred_t input = {0};
                twfRequire(wloopDefer(f.env.loop, &input, acknowledgeAndSignal, &action), "ACK callback rejected");
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(! wloopDeferPending(&input), "ACK callback did not run");
                if (! action.done)
                    wwSleepMS(1);
            }
            twfRequire(action.done && lineIsAlive(carrierLine(&f)) &&
                           quicGetContext(f.node, carrierLine(&f)) == context && ! context->release_pressure,
                       "ACK feedback retained a decision or retired the carrier");
            if (action.finish)
                twfRequire(context->application_line == NULL && context->draining,
                           "application Finish did not cancel its pressure release");
            else
            {
                twfRequire(applicationHeld(&f) && tunnelConsumerPaused(f.node, carrierLine(&f), client != 0) &&
                               ! context->pressure,
                           "ACK did not release its own pressure");
                carrierSignal(&f, client != 0, false);
                twfRequire(! applicationHeld(&f), "carrier release did not resume the application once");
                finishApplication(&f);
            }
            waitForRetirement(&f);
            twfRequire(peer.length == count + 1U && peer.bytes[count] == 'b' && peer.peer_fin,
                       "pressure lost accepted application bytes or FIN");
            destroyPeer(&f);
        }
    }
}

static void testReliableFinalReply(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned abort = 0; abort < 2; ++abort)
        {
            est_fixture_t f;
            setupPeer(&f, client != 0);
            handshakePeer(&f);
            peer.abort_on_final_wire = abort != 0;
            sendApplication(&f, "final");
            finishApplication(&f);
            twfRequire(! lineIsAlive(applicationLine(&f)), "application Finish did not retire its exact line");
            twfRequireLineStateZeroed(applicationLine(&f), f.node, "application state survived Finish");
            if (abort)
            {
                /* If data was emitted just before Finish, FIN still produces
                 * a final wire callback in which the carrier requests close. */
                waitForRetirement(&f);
                twfRequire(f.up_finish_count == 0 && f.down_finish_count == 0,
                           "carrier Finish reflected into an already finished endpoint");
            }
            else
            {
                twfRequire(lineIsAlive(carrierLine(&f)), "application Finish prematurely destroyed its carrier");
                waitForRetirement(&f);
                twfRequire(peer.length == 5 && memoryCompare(peer.bytes, "final", 5) == 0 && peer.peer_fin,
                           "final accepted bytes or reliable FIN did not reach the peer");
                twfRequire(ww_quic_engine_closing(peer.engine) || ww_quic_engine_closed(peer.engine),
                           "normal final reply expired before both FIN directions completed");
                twfRequire(client ? f.up_finish_count == 1 && f.down_finish_count == 0
                                  : f.up_finish_count == 0 && f.down_finish_count == 1,
                           "reliable close notified the finished application or missed carrier Finish");
            }
            twfRequire(peer.final_wire != 0 && f.est_count == 0,
                       "final wire work reflected a signal into the retired application");
            destroyPeer(&f);
        }
    }
}

static const char kPeerTail[] = "last";

static void finishAfterPeerTail(tunnel_t *t, line_t *l)
{
    est_fixture_t *f      = estContext(t);
    const bool     client = fixtureIsClient(f);
    const size_t   length = client ? f->down_len : f->up_len;
    const uint8_t *bytes  = client ? f->down : f->up;
    twfRequire(l == applicationLine(f) && length == sizeof(kPeerTail) - 1 &&
                   memoryCompare(bytes, kPeerTail, length) == 0,
               "peer FIN overtook its preceding application bytes");
    twfRequire(lineIsAlive(carrierLine(f)), "peer FIN retired the carrier before notifying the application");
    fixtureFinish(t, l);
}

static void heldServiceInit(est_fixture_t *f, line_t *l)
{
    twfRequire(applicationHeld(f), "the opening batch lost the carrier hold");
    eagerInit(f, l);
}

static void testServerOpeningBatch(void)
{
    if (! roleEnabled(false))
        return;
    est_fixture_t f;
    setupPeer(&f, false);
    twfRequire(! owned_line && ! f.init_count, "a server created its service before an opening");
    f.on_init         = heldServiceInit;
    f.next->fnFinishU = finishAfterPeerTail;
    tunnelHoldPressure(f.prev, f.line, false);
    twfRequire(! owned_line && tunnelConsumerPaused(f.node, f.line, false), "carrier state before service Init");

    // Stop the client just after it writes its encrypted marker. Append
    // plaintext and FIN before the server processes READY.
    const uint64_t deadline   = ww_quic_now_us() + 1000000;
    peer.hold_packets         = true;
    while (ww_quic_now_us() < deadline)
    {
        pumpPeer(&f, false);
        if (ww_quic_engine_ready(peer.engine))
            break;
        ww_quic_event_t event;
        if (ww_quic_engine_peek(peer.engine, &event))
        {
            twfRequire(event.type == WW_QUIC_EVENT_DATAGRAM, "client opened out of order");
            deliverPeerPacket(&f, takePeerPacket(&f, &event));
        }
        else
            wwSleepMS(1);
    }
    twfRequire(ww_quic_engine_ready(peer.engine) && ! owned_line && ! f.init_count,
               "incomplete opening initialized a service");
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) kPeerTail, sizeof(kPeerTail) - 1) &&
                   ww_quic_engine_finish(peer.engine) && ww_quic_engine_flush(peer.engine),
               "peer opening flight did not accept final bytes");
    peer.fin_sent             = true;
    peer.hold_packets         = false;
    quic_context_t *context   = quicGetContext(f.node, f.line);
    twfRequire(quicEnter(context), "could not stage a server event batch");
    while (ww_quic_now_us() < deadline && ! ww_quic_engine_peer_finished(context->engine))
    {
        pumpPeer(&f, false);
        while (quicFeedCarrierDatagram(context))
            continue;
        if (! ww_quic_engine_peer_finished(context->engine))
            wwSleepMS(1);
    }
    twfRequire(! owned_line && ! f.init_count && ww_quic_engine_ready(context->engine) &&
                   ww_quic_engine_peer_finished(context->engine) &&
                   ww_quic_engine_unread(context->engine) == sizeof(kPeerTail) - 1,
               "server did not stage READY, plaintext and FIN together");
    quicLeave(context);
    wloop_deferred_t wake = {0};
    twfRequire(wloopDefer(f.env.loop, &wake, quicWake, context), "server pump wake refused");
    waitForRetirement(&f);
    twfRequire(f.init_count == 1 && f.est_count == 2 && f.up_finish_count == 1 && f.down_finish_count == 1 &&
                   peer.length == 12 && memoryCompare(peer.bytes, "server-first", 12) == 0,
               "server startup lost a greeting, pressure, repeated Est or Finish");
    destroyPeer(&f);
}

static void testPeerFinish(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);
        handshakePeer(&f);
        if (client)
            f.prev->fnFinishD = finishAfterPeerTail;
        else
            f.next->fnFinishU = finishAfterPeerTail;
        twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) kPeerTail, sizeof(kPeerTail) - 1),
                   "peer final write was refused");
        twfRequire(ww_quic_engine_finish(peer.engine), "peer FIN was refused");
        peer.fin_sent = true;
        waitForRetirement(&f);
        twfRequire(f.up_finish_count == 1 && f.down_finish_count == 1,
                   "peer FIN did not retire application and carrier exactly once");
        twfRequire(peer.peer_fin, "peer-first close did not receive the node's reciprocal FIN");
        destroyPeer(&f);
    }
}

static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    discard twfLinkedTurn(owner, line);
}

static void requireCarrierOpen(est_fixture_t *f)
{
    const bool client = fixtureIsClient(f);
    twfRequire(! tunnelConsumerPaused(client ? f->next : f->prev, carrierLine(f), ! client),
               "slow reader blocked carrier ACK and control traffic");
}

static void pauseReader(est_fixture_t *f)
{
    const bool client = fixtureIsClient(f);
    tunnelHoldPressure(client ? f->prev : f->next, applicationLine(f), ! client);
    requireCarrierOpen(f);
}

static void stagePeerPackets(est_fixture_t *f, buffer_queue_t *admitted, bool finish)
{
    const size_t before = bufferqueueGetEntryCount(admitted);
    if (finish)
    {
        twfRequire(ww_quic_engine_finish(peer.engine), "peer FIN was refused");
        peer.fin_sent = true;
    }
    twfRequire(ww_quic_engine_flush(peer.engine), "peer flush failed");
    ww_quic_event_t event;
    while (ww_quic_engine_peek(peer.engine, &event))
    {
        twfRequire(event.type == WW_QUIC_EVENT_DATAGRAM, "peer produced an unexpected event while staging packets");
        sbuf_t *packet = takePeerPacket(f, &event);
        twfRequire(packet != NULL, "the open carrier lost its already-admitted packet");
        bufferqueuePushBack(admitted, packet);
    }
    twfRequire(bufferqueueGetEntryCount(admitted) > before, "peer output did not reach the admitted carrier batch");
}

static void deliverAdmittedPackets(est_fixture_t *f, buffer_queue_t *admitted)
{
    sbuf_t *packet;
    while ((packet = bufferqueuePopFront(admitted)) != NULL)
        deliverPeerPacket(f, packet);
    bufferqueueDestroy(admitted);
}

static void deliverPeerBatch(est_fixture_t *f, bool finish)
{
    buffer_queue_t admitted;
    bufferqueueInitEmpty(&admitted);
    stagePeerPackets(f, &admitted, finish);
    deliverAdmittedPackets(f, &admitted);
    discard wloopProcessEvents(f->env.loop, 0);
}

static unsigned parkFinalUpload(est_fixture_t *f)
{
    const unsigned count = kPeerMaxBuffers * 3 / 4 + 1;
    for (unsigned n = 0; n < count; ++n)
        sendApplication(f, "a");
    sendApplication(f, "b");
    twfRequire(tunnelReceiverPayloadPending(f->node, applicationLine(f), fixtureIsClient(f)),
               "QUIC did not park a final write behind the high-water mark");
    return count + 1;
}

static uint8_t expected_reply[kHeldReplyBytes];

static input_result_t captureSlowReply(tunnel_t *t, line_t *line, input_t *input)
{
    requireCallbackSide(t, line);
    est_fixture_t *f  = estContext(t);
    const bool     up = t == f->next;
    if (park_next_reply)
    {
        park_next_reply = false;
        return twfParkCurrentWrite(&reply_gate, t, line, up, input);
    }
    sbuf_t      *buffer   = inputTake(input);
    size_t      *received = up ? &f->up_len : &f->down_len;
    const size_t length   = sbufGetLength(buffer);
    twfRequire(length <= sizeof(expected_reply) - *received &&
                   memoryCompare(sbufGetRawPtr(buffer), expected_reply + *received, length) == 0,
               "the resumed reader received missing, repeated or reordered bytes");
    *received += length;
    lineReuseBuffer(line, buffer);
    return kInputReady;
}

static void slowReader(bool client, bool parked)
{
    est_fixture_t f;
    setupPeer(&f, client);
    handshakePeer(&f);
    tunnel_t *reader = client ? f.prev : f.next;
    line_t   *app    = applicationLine(&f);
    if (client)
        reader->fnPayloadD = captureSlowReply;
    else
        reader->fnPayloadU = captureSlowReply;
    if (parked)
        park_next_reply = true;
    else
        pauseReader(&f);

    // Send beyond one receive window while the reverse direction needs
    // real ACKs to reopen the gate and transmit its last byte.
    const unsigned upload = parkFinalUpload(&f);
    for (size_t i = 0; i < sizeof(expected_reply); ++i)
        expected_reply[i] = (uint8_t) (i * 19 + i / 137);
    const uint64_t deadline = ww_quic_now_us() + 1000000;
    size_t         sent     = 0;
    bool           complete = false;
    while (ww_quic_now_us() < deadline)
    {
        if (sent < sizeof(expected_reply) && ww_quic_engine_write(peer.engine, expected_reply + sent, 8192))
            sent += 8192;
        stepPeer(&f);
        twfRequire(lineIsAlive(app) && lineIsAlive(carrierLine(&f)), "slow reader lost its association");
        requireCarrierOpen(&f);
        const quic_context_t *context = quicGetContext(f.node, app);
        const uint64_t        unread  = ww_quic_engine_unread(context->engine);
        const size_t          handed  = lineQueuedCost(app, ! client).bytes;
        // The server consumed the opening marker at offset zero. Reading
        // one small parked write cannot yet trigger a window update.
        const size_t window = kPeerReceiveWindow - ! client;
        twfRequire(unread + handed <= window && ! (client ? f.down_len : f.up_len),
                   "application pressure replenished stream credit or advanced the reader");
        ww_quic_storage_t storage;
        ww_quic_engine_storage(context->engine, &storage);
        if (sent == sizeof(expected_reply) && unread + handed == window && peer.length == upload &&
            storage.send_bytes == 0 && ! applicationHeld(&f))
        {
            complete = true;
            break;
        }
        wwSleepMS(1);
    }
    twfRequire(complete && peer.bytes[upload - 1] == 'b' && tunnelPayloadPending(app, ! client) == parked,
               "live pressure or a parked reply stranded ACKs or the final reverse write");
    if (parked)
        twfReleasePayload(&reply_gate);
    else
        tunnelReleaseInput(reader, app, ! client);
    const uint64_t resumed = ww_quic_now_us() + 1000000;
    while ((client ? f.down_len : f.up_len) < sizeof(expected_reply) && ww_quic_now_us() < resumed)
    {
        stepPeer(&f);
        wwSleepMS(1);
    }
    twfRequire((client ? f.down_len : f.up_len) == sizeof(expected_reply), "Resume failed to return receive credit");
    finishApplication(&f);
    waitForRetirement(&f);
    twfRequire(peer.peer_fin && peer.length == upload, "resumed stream lost its ordered FIN");
    destroyPeer(&f);
}

static void testSlowReader(void)
{
    for (unsigned client = 0; client < 2; ++client)
        if (roleEnabled(client != 0))
            for (unsigned parked = 0; parked < 2; ++parked)
                slowReader(client != 0, parked != 0);
}

static void replyBehindSendGate(bool client, bool sealed, bool peer_fin)
{
    est_fixture_t f;
    setupPeer(&f, client);
    handshakePeer(&f);
    if (sealed)
        pauseReader(&f);
    const unsigned total = parkFinalUpload(&f);
    if (sealed)
    {
        finishApplication(&f);
        requireCarrierOpen(&f);
    }

    // Keep the upload at the adapter. The peer sends its reply and optional
    // FIN before it can acknowledge any of the writes holding the gate.
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "R", 1), "peer reply was refused");
    deliverPeerBatch(&f, peer_fin);
    const size_t received = client ? f.down_len : f.up_len;
    twfRequire(sealed ? received == 0 : received == 1 && (client ? f.down : f.up)[0] == 'R',
               "QUIC lost a live reply or sent one to a departed reader");
    if (peer_fin)
    {
        const quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
        twfRequire(context && ww_quic_engine_peer_finished(context->engine) && context->drain_deadline_us &&
                       context->application_line == applicationLine(&f) && ! context->fin_sent,
                   "peer FIN overtook the final gated write or left it without a drain deadline");
    }
    if (! sealed && ! peer_fin)
        finishApplication(&f);
    waitForRetirement(&f);
    twfRequire(peer.peer_fin && peer.length == total && peer.bytes[total - 1] == 'b',
               "application close lost queued input or reciprocal FIN");
    destroyPeer(&f);
}

typedef enum
{
    kFinAfterEOF,
    kFinBeforeEOF,
    kFinBehindRelay,
    kPlaintextBeforeEOF,
    kPauseAtEOF,
    kResumeBeforeEOF,
    kFinAndResumeBeforeEOF,
    kLiveReader
} reader_case_t;

static void adapterFinish(tunnel_t *t, line_t *line)
{
    requireCallbackSide(t, line);
    est_fixture_t *f = estContext(t);
    twfRequire((fixtureIsClient(f) ? f->down_len : f->up_len) == 1, "adapter EOF overtook its accepted reply");
    if (fixtureIsClient(f))
        previous_finished = true;
    else
        next_finished = true;
}

static void parkedReply(bool client, reader_case_t order)
{
    est_fixture_t f;
    tunnel_t     *relay = NULL;
    setupQuicPath(&f, client, 65536, kPeerMaxBuffers, order == kFinBehindRelay ? &relay : NULL);
    initializePeer(&f, client);
    handshakePeer(&f);
    const unsigned total  = parkFinalUpload(&f);
    line_t        *app    = applicationLine(&f);
    tunnel_t      *reader = client ? f.prev : f.next;
    tunnel_drain_t write  = {0};
    park_next_reply       = true;
    twfRequire(tunnelRetainDrain(reader, app, &write), "could not retain adapter write");
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "R", 1), "peer reply was refused");
    deliverPeerBatch(&f, false);
    twfRequire(tunnelPayloadPending(app, ! client), "reply was not parked at the adapter");

    // Keep ACKs behind the reply until both directions have a waiting write.
    if (order != kFinAfterEOF && order != kPauseAtEOF && order != kResumeBeforeEOF)
    {
        if (order == kPlaintextBeforeEOF)
            twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "X", 1), "second peer reply refused");
        deliverPeerBatch(&f, order != kPlaintextBeforeEOF);
        const quic_context_t *context = quicGetContext(f.node, app);
        twfRequire(context && tunnelNotifyPending(f.node, app, ! client, kNotifyReaderGone) && ! context->draining,
                   "QUIC skipped a live reader's handoff");
    }
    const bool held = order == kPauseAtEOF || order == kResumeBeforeEOF || order == kFinAndResumeBeforeEOF;
    if (held)
    {
        requireCarrierOpen(&f);
        if (order != kPauseAtEOF)
        {
            twfReholdBeforeReplay(&reply_gate);
            requireCarrierOpen(&f);
        }
    }

    if (order != kLiveReader)
    {
        if (client)
            reader->fnFinishD = adapterFinish;
        else
            reader->fnFinishU = adapterFinish;
        tunnelCloseAfterInput(reader, app, ! client);
        if (relay)
            twfRequire(! tunnelOutputSealed(f.node, app, ! client) && tunnelIsTransparentForLine(relay, app),
                       "relay fixture sealed the QUIC edge directly");
        if (order == kFinAfterEOF)
            deliverPeerBatch(&f, true);
        requireCarrierOpen(&f);

        const uint64_t deadline = ww_quic_now_us() + 1000000;
        while (peer.length < total && lineIsAlive(app) && ww_quic_now_us() < deadline)
        {
            stepPeer(&f);
            wwSleepMS(1);
        }
        twfRequire(peer.length == total && peer.bytes[total - 1] == 'b' && ! peer.peer_fin &&
                       tunnelPayloadPending(app, ! client) && ! (client ? f.down_len : f.up_len),
                   "the parked reply blocked the final upload or was discarded on read EOF");
    }
    twfRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &reply_gate), "adapter lost its write wake");
    waitForRetirement(&f);
    twfRequire(! app->aborting && applicationFinished(&f) && (client ? f.down_len : f.up_len) == 1 &&
                   (client ? f.down : f.up)[0] == 'R' && peer.length == total && peer.bytes[total - 1] == 'b' &&
                   peer.peer_fin,
               "QUIC lost or repeated a write or FIN");
    destroyPeer(&f);
    if (relay)
        tunnelDestroy(relay);
}

static void testFinishBehindSendGate(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        replyBehindSendGate(client != 0, false, false);
        replyBehindSendGate(client != 0, true, false);
        replyBehindSendGate(client != 0, true, true);
        replyBehindSendGate(client != 0, false, true);
        for (reader_case_t order = kFinAfterEOF; order <= kLiveReader; ++order)
            parkedReply(client != 0, order);
    }
}

typedef enum
{
    kTailHandedOff,
    kTailComplete,
    kTailEarlyFin,
    kTailGap,
    kTailOnlyGap,
    kTailNoFin,
    kTailRefused,
    kTailAbort
} carrier_tail_t;

static void stageReply(est_fixture_t *f, buffer_queue_t *packets, const char *bytes)
{
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) bytes, strlen(bytes)), "peer reply was refused");
    stagePeerPackets(f, packets, false);
}

static void reblockAfterA(est_fixture_t *f, line_t *app)
{
    discard app;
    f->on_up = f->on_down = NULL;
    park_next_reply       = true;
}

static void carrierTail(bool client, carrier_tail_t order)
{
    est_fixture_t f;
    if (order == kTailComplete)
    {
        setupQuicWithBudget(&f, client, 2 * 1024 * 1024, 1024);
        initializePeer(&f, client);
    }
    else
        setupPeer(&f, client);
    handshakePeer(&f);
    line_t        *app     = applicationLine(&f);
    line_t        *carrier = carrierLine(&f);
    tunnel_t      *reader  = client ? f.prev : f.next;
    tunnel_drain_t write   = {0};
    park_next_reply        = true;
    twfRequire(tunnelRetainDrain(reader, app, &write), "could not retain adapter write");

    // A reaches WW, BC waits in QUICHE, and carrier loss can leave
    // further packets already admitted to the driver.
    buffer_queue_t packets, delayed;
    bufferqueueInitEmpty(&packets);
    bufferqueueInitEmpty(&delayed);
    if (order == kTailComplete)
    {
        // Put BC and DE across the pinned sequencer's 8 KiB block boundary.
        // On the server the opening marker already occupied stream offset 0.
        const uint8_t prefix[8192] = {0};
        const size_t  length       = sizeof(prefix) - 3 - ! client;
        park_next_reply            = false;
        if (client)
            reader->fnPayloadD = discardWire;
        else
            reader->fnPayloadU = discardWire;
        twfRequire(ww_quic_engine_write(peer.engine, prefix, length), "peer prefix was refused");
        const uint64_t deadline = ww_quic_now_us() + 1000000;
        while ((client ? f.down_len : f.up_len) < length && ww_quic_now_us() < deadline)
            stepPeer(&f);
        twfRequire((client ? f.down_len : f.up_len) == length, "prefix did not reach the application");
        if (client)
            reader->fnPayloadD = fixturePayload;
        else
            reader->fnPayloadU = fixturePayload;
        f.down_len = f.up_len = 0;
        park_next_reply       = true;
    }
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "A", 1), "peer A refused");
    deliverPeerBatch(&f, false);
    if (order == kTailOnlyGap)
    {
        // A standalone FIN reveals the missing suffix. There are no
        // readable stream bytes or queued packets when the carrier ends.
        stageReply(&f, &delayed, "BC");
        deliverPeerBatch(&f, true);
    }
    else if (order != kTailHandedOff)
    {
        twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "BC", 2), "peer BC refused");
        deliverPeerBatch(&f, false);
        // Cross the pump quota before the last data and FIN.
        if (order == kTailComplete)
            for (unsigned i = 0; i < kQuicPumpWork; ++i)
                bufferqueuePushBack(&packets, estBytes(carrier, "", 0));
        stageReply(&f, order == kTailEarlyFin || order == kTailGap ? &delayed : &packets, "DE");
        if (order != kTailNoFin)
            stagePeerPackets(&f, &packets, true);
    }
    requireCarrierOpen(&f);
    quic_context_t *context = quicGetContext(f.node, carrier);
    twfRequire(context && quicEnter(context), "could not stage the final carrier batch");
    deliverAdmittedPackets(&f, &packets);
    if (order == kTailEarlyFin)
        deliverAdmittedPackets(&f, &delayed);
    else
        bufferqueueDestroy(&delayed); // Omit the missing bytes in the gap cases.
    quicLeave(context);
    twfRequire(tunnelReceiverPayloadPending(reader, app, ! client), "A was not parked at the adapter");
    twfRequire(
        ww_quic_engine_receive_pending(context->engine) == (order != kTailHandedOff) &&
            ww_quic_engine_unread(context->engine) == (order == kTailHandedOff || order == kTailOnlyGap ? 0U : 2U) &&
            (bufferqueueGetEntryCount(&context->input) != 0) == (order != kTailHandedOff && order != kTailOnlyGap),
        "carrier loss did not separate the WW, engine and datagram queues");

    buffer_budget_t budget;
    if (order == kTailComplete || order == kTailRefused)
    {
        // Fit one two-byte record, or only A for the refusal control.
        const size_t limit = order == kTailComplete ? 2 : 1;
        bufferbudgetInit(&budget, (buffer_budget_cost_t) {.bytes = limit, .charge = SIZE_MAX});
        twfRequire(lineTryRebindBudget(reader, app, ! client, &budget, SIZE_MAX), "cannot limit reply queue");
        if (order == kTailComplete)
            f.on_up = f.on_down = reblockAfterA;
    }
    if (order == kTailAbort)
        tunnelFailLine(client ? f.next : f.prev, carrier);
    else
        requestCarrierClose(&f);
    twfRequire(! applicationFinished(&f) && ! (client ? f.down_len : f.up_len),
               "carrier loss bypassed the blocked writer");
    const bool released = tunnelRunDrain(&write, twfReleaseSessionWrite, &reply_gate);
    discard    wloopProcessEvents(f.env.loop, 0);
    if (order == kTailComplete)
    {
        twfRequire(tunnelFinishIsDeferred(f.node, carrier) && lineQueuedCost(app, ! client).bytes == 2 &&
                       (client ? f.down_len : f.up_len) == 1 && ! applicationFinished(&f),
                   "reblocked adapter lost BC or admitted DE early");
        twfRequire(tunnelRetainDrain(reader, app, &write) &&
                       tunnelRunDrain(&write, twfReleaseSessionWrite, &reply_gate),
                   "adapter could not release BC");
        discard wloopProcessEvents(f.env.loop, 0);
    }
    if (order == kTailComplete || order == kTailRefused)
        bufferbudgetAssertEmpty(&budget);
    const unsigned finishes = client ? f.down_finish_count : f.up_finish_count;
    const size_t   received = client ? f.down_len : f.up_len;
    twfRequire(! (client ? f.up_finish_count : f.down_finish_count), "QUIC reflected Finish toward a closed carrier");
    if (order == kTailGap || order == kTailOnlyGap || order == kTailNoFin || order == kTailAbort ||
        order == kTailRefused)
    {
        twfRequire(app->aborting && ! finishes, "QUIC reported a clean end after losing a required tail");
        if (order == kTailAbort)
            twfRequire(! released && ! received, "forced carrier Abort allowed a late write");
        if (order == kTailRefused)
            twfRequire(released && received == 1, "the admission control failed before the refused handoff");
    }
    else
    {
        const size_t expected = order == kTailHandedOff ? 1 : 5;
        twfRequire(released && ! app->aborting && finishes == 1 && received == expected &&
                       memoryCompare(client ? f.down : f.up, "ABCDE", expected) == 0,
                   "carrier Finish lost or repeated the complete reply or its Finish");
    }
    destroyPeer(&f);
}

static void testCarrierFinishWithParkedReply(void)
{
    for (unsigned client = 0; client < 2; ++client)
        if (roleEnabled(client != 0))
            for (carrier_tail_t order = kTailHandedOff; order <= kTailAbort; ++order)
                carrierTail(client != 0, order);
}

typedef enum
{
    kDrainUnblock,
    kDrainReaderEOF,
    kDrainReaderFinish,
    kDrainReaderAbort,
    kDrainCarrierAbort,
    kDrainLineExpiry,
    kDrainTimerExpiry,
    kDrainWorkerStop
} drain_end_t;

static void endReceiveDrain(bool client, drain_end_t end)
{
    est_fixture_t f;
    setupPeer(&f, client);
    handshakePeer(&f);
    line_t        *app     = applicationLine(&f);
    line_t        *carrier = carrierLine(&f);
    tunnel_t      *reader  = client ? f.prev : f.next;
    tunnel_drain_t write   = {0};
    park_next_reply        = true;
    twfRequire(tunnelRetainDrain(reader, app, &write), "could not retain adapter write");

    // Let FIN arrive before BC. As soon as BC fills the gap the engine
    // knows the final offset, even though A has not reached the adapter.
    buffer_queue_t delayed;
    bufferqueueInitEmpty(&delayed);
    twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "A", 1), "peer A refused");
    deliverPeerBatch(&f, false);
    stageReply(&f, &delayed, "BC");
    deliverPeerBatch(&f, true);
    deliverAdmittedPackets(&f, &delayed);
    discard         wloopProcessEvents(f.env.loop, 0);
    quic_context_t *context = quicGetContext(f.node, carrier);
    twfRequire(context && ww_quic_engine_peer_finished(context->engine) && ! bufferqueueGetEntryCount(&context->input),
               "peer FIN did not become definitive before carrier Finish");
    requestCarrierClose(&f);
    twfRequire(tunnelFinishIsDeferred(f.node, carrier) && tunnelInputHeld(f.node, app, client) &&
                   tunnelReceiverPayloadPending(reader, app, ! client) && ! applicationFinished(&f),
               "carrier failed to retain the complete reply");
    switch (end)
    {
    case kDrainUnblock:
        // The last handoff can stay parked after QUIC retires.
        f.on_up = f.on_down = reblockAfterA;
        twfRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &reply_gate) && ! lineIsAlive(carrier) &&
                       lineQueuedCost(app, ! client).bytes == 2 && tunnelRetainDrain(reader, app, &write),
                   "QUIC kept the carrier after handing off BC or lost the queued write");
        break;
    case kDrainReaderEOF:
        if (client)
            reader->fnFinishD = adapterFinish;
        else
            reader->fnFinishU = adapterFinish;
        tunnelCloseAfterInput(reader, app, ! client);
        twfRequire(! lineIsAlive(carrier) && tunnelReceiverPayloadPending(reader, app, ! client),
                   "reader EOF held the carrier or canceled A");
        break;
    case kDrainReaderFinish:
        finishApplication(&f);
        twfRequire(! lineIsAlive(carrier) && ! lineIsAlive(app) && ! app->aborting && ! f.up_finish_count &&
                       ! f.down_finish_count,
                   "competing Finish retained or reflected a close");
        destroyPeer(&f);
        return;
    case kDrainReaderAbort:
        tunnelFailLine(reader, app);
        break;
    case kDrainCarrierAbort:
        tunnelFailLine(f.node, carrier);
        break;
    case kDrainLineExpiry:
        twfSetTimeMS(twfCloseDeadlineMS(carrier));
        break;
    case kDrainTimerExpiry: {
        const uint64_t deadline = context->drain_deadline_us;
        while (lineIsAlive(carrier) && ww_quic_now_us() < deadline + 500000)
        {
            discard wloopProcessEvents(f.env.loop, 0);
            wwSleepMS(1);
        }
        twfRequire(! lineIsAlive(carrier) && ww_quic_now_us() >= deadline, "receive deadline did not end the drain");
        break;
    }
    case kDrainWorkerStop:
        f.node->onQuiesceRequest(f.node);
        twfBeginWorkerQuiesce(&f.env.worker);
        twfDrainWorkerDispatch(&f.env.worker);
        f.node->onWorkerStop(f.node, 0);
        break;
    }
    const bool released = tunnelRunDrain(&write, twfReleaseSessionWrite, &reply_gate);
    if (end == kDrainLineExpiry)
        twfSetTimeMS(0);
    const size_t received = client ? f.down_len : f.up_len;
    if (end == kDrainUnblock || end == kDrainReaderEOF)
    {
        const size_t expected = end == kDrainUnblock ? 3 : 1;
        twfRequire(released && ! app->aborting && applicationFinished(&f) && received == expected &&
                       memoryCompare(client ? f.down : f.up, "ABC", expected) == 0,
                   "carrier drain mishandled an earlier handoff or the private suffix");
    }
    else
        twfRequire(app->aborting && ! applicationFinished(&f) && received <= 1,
                   "a canceled receive drain delivered a late suffix or clean Finish");
    destroyPeer(&f);
}

static void testReceiveDrainLifecycle(void)
{
    for (unsigned client = 0; client < 2; ++client)
        if (roleEnabled(client != 0))
            for (drain_end_t end = kDrainUnblock; end <= kDrainWorkerStop; ++end)
                endReceiveDrain(client != 0, end);
}

static void waitForPausedReply(est_fixture_t *f, const uint8_t *expected)
{
    const quic_context_t *context  = quicGetContext(f->node, carrierLine(f));
    uint64_t              deadline = context->drain_deadline_us;
    while (ww_quic_now_us() < deadline)
    {
        stepPeer(f);
        if (peer.peer_fin && ww_quic_engine_finish_acked(peer.engine) &&
            (ww_quic_engine_closing(peer.engine) || ww_quic_engine_closed(peer.engine)))
        {
            twfRequire(peer.length == kHeldReplyBytes && memoryCompare(peer.bytes, expected, kHeldReplyBytes) == 0,
                       "paused application lost or reordered accepted bytes during close");
            waitForRetirement(f);
            return;
        }
        wwSleepMS(1);
    }
    twfRequire(false, "paused application failed reliable close before the drain deadline");
}

static void testPausedReaderDrain(void)
{
    uint8_t expected[kHeldReplyBytes];
    for (size_t i = 0; i < sizeof(expected); ++i)
        expected[i] = (uint8_t) (i * 29 + i / 257);
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned peer_first = 0; peer_first < 2; ++peer_first)
        {
            est_fixture_t f;
            setupPeer(&f, client != 0);
            handshakePeer(&f);
            buffer_queue_t admitted;
            bufferqueueInitEmpty(&admitted);
            if (peer_first)
                stagePeerPackets(&f, &admitted, true);
            pauseReader(&f);
            const size_t chunk = 8192;
            for (size_t offset = 0; offset < sizeof(expected); offset += chunk)
                sendApplicationBytes(&f, expected + offset, chunk);
            twfRequire(lineIsAlive(carrierLine(&f)), "fixture carrier closed during bulk application admission");
            quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
            twfRequire(context != NULL, "fixture lost its association during bulk application admission");
            ww_quic_storage_t storage;
            ww_quic_engine_storage(context->engine, &storage);
            const buffer_budget_cost_t queued = bufferbudgetGetUsage(&context->application_budget);
            twfRequire(storage.send_bytes + queued.bytes >= sizeof(expected) && peer.length == 0,
                       "fixture did not leave more than one receive window of accepted bytes outstanding");

            if (peer_first)
                deliverAdmittedPackets(&f, &admitted);
            else
            {
                bufferqueueDestroy(&admitted);
                finishApplication(&f);
            }
            twfRequire(! lineIsAlive(applicationLine(&f)) && lineIsAlive(carrierLine(&f)),
                       "closing an application did not leave its carrier available");
            requireCarrierOpen(&f);
            waitForPausedReply(&f, expected);
            destroyPeer(&f);
        }
    }
}

static void testSplitApplicationWrite(void)
{
    uint8_t expected[kHeldReplyBytes];
    for (size_t i = 0; i < sizeof(expected); ++i)
        expected[i] = (uint8_t) (i * 13 + i / 251);
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);
        handshakePeer(&f);
        pauseReader(&f);

        /* The 128 KiB charge limit fits the backing and the first 16 KiB
         * copy, but the last 8 KiB must wait for the first ACK. */
        sbuf_t *buffer = twfTrackAcquired(sbufCreate(108 * 1024));
        sbufAppendBytesInPlace(buffer, expected, sizeof(expected));
        const size_t charge = sbufGetQueueCharge(buffer);
        sendApplicationBuffer(&f, buffer);
        twfRequire(lineIsAlive(carrierLine(&f)), "carrier closed on the first split QUIC write");
        quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
        twfRequire(context && applicationHeld(&f), "split QUIC write did not retain allocation pressure");
        const sbuf_t              *front  = bufferqueueFront(&context->application);
        const size_t               suffix = sizeof(expected) - WW_QUIC_WRITE_CHUNK;
        const buffer_budget_cost_t queued = bufferbudgetGetUsage(&context->application_budget);
        ww_quic_storage_t          storage;
        ww_quic_engine_storage(context->engine, &storage);
        twfRequire(bufferqueueGetEntryCount(&context->application) == 1 && sbufGetLength(front) == suffix &&
                       memoryEqual(sbufGetRawPtr(front), expected + WW_QUIC_WRITE_CHUNK, suffix) &&
                       queued.bytes == suffix && queued.charge == charge && storage.send_bytes >= WW_QUIC_WRITE_CHUNK &&
                       storage.send_allocation + charge + suffix >
                           bufferbudgetGetLimits(&context->application_budget).charge,
                   "split QUIC write lost its suffix or released its allocation before the ACK");
        finishApplication(&f);
        twfRequire(! lineIsAlive(applicationLine(&f)) && lineIsAlive(carrierLine(&f)),
                   "application Finish did not leave the carrier to drain the split write");
        context = quicGetContext(f.node, carrierLine(&f));
        twfRequire(context && ! context->fin_sent && bufferqueueGetLength(&context->application) == suffix,
                   "application Finish overtook the queued QUIC suffix");
        requireCarrierOpen(&f);
        waitForPausedReply(&f, expected);
        destroyPeer(&f);
    }
}

static void testPausedReaderStop(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned quiesce = 0; quiesce < 2; ++quiesce)
        {
            est_fixture_t f;
            setupPeer(&f, client != 0);
            handshakePeer(&f);
            pauseReader(&f);
            sendApplication(&f, "queued");
            finishApplication(&f);
            if (quiesce)
            {
                twfRequire(wloopRequestQuiesce(f.env.loop), "fixture could not request worker stop");
                quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
                twfRequire(wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop) &&
                               ! lineIsAlive(applicationLine(&f)) && lineIsAlive(carrierLine(&f)),
                           "stop request interrupted the admitted application Finish");
                /* The close reconciliation staged FIN after the pump's work loop.
                 * Both its owner continuation and the independent drain deadline must survive the request. */
                twfRequire(context != NULL && context->draining && context->fin_sent &&
                               tunnelWakeIsTimer(&context->alarm) && tunnelWakePending(&context->pump_deferred),
                           "stop request prevented admitted final-flush progress");
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(wloopIsQuiescing(f.env.loop), "the next checkpoint did not observe the stop request");
                f.node->onQuiesceRequest(f.node);
                twfBeginWorkerQuiesce(&f.env.worker);
                twfDrainWorkerDispatch(&f.env.worker);
                f.node->onWorkerStop(f.node, 0);
                twfRequire(! f.up_finish_count && ! f.down_finish_count,
                           "checkpoint drain sent Finish in the wrong direction");
            }
            else
            {
                requestCarrierClose(&f);
                twfRequire(peer.final_wire == 0 && f.up_finish_count == 0 && f.down_finish_count == 0,
                           "carrier Finish continued protocol work or reflected Finish");
            }
            requireSettled(&f);
            destroyPeer(&f);
        }
    }
}

static input_result_t replyThenFinish(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buffer = inputTake(input);
    requireCallbackSide(t, l);
    est_fixture_t *f = estContext(t);
    twfRequire(sbufGetLength(buffer) == 1 && *(const uint8_t *) sbufGetRawPtr(buffer) == 'R',
               "nested final-reply application received the wrong request");
    lineReuseBuffer(l, buffer);
    sendApplication(f, "final");
    finishApplication(f);
    return kInputReady;
}

static void testNestedFinalReply(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);
        handshakePeer(&f);
        if (client)
            f.prev->fnPayloadD = replyThenFinish;
        else
            f.next->fnPayloadU = replyThenFinish;
        twfRequire(ww_quic_engine_write(peer.engine, (const uint8_t *) "R", 1), "final request was refused");
        twfRequire(ww_quic_engine_flush(peer.engine), "final request flush failed");
        waitForRetirement(&f);
        twfRequire(peer.length == 5 && memoryCompare(peer.bytes, "final", 5) == 0 && peer.peer_fin,
                   "application Payload callback discarded its reentrant final reply and Finish");
        twfRequire(client ? f.up_finish_count == 1 && f.down_finish_count == 0
                          : f.up_finish_count == 0 && f.down_finish_count == 1,
                   "nested final reply reflected Finish to its application");
        destroyPeer(&f);
    }
}

static void testFinishBeforeReadiness(void)
{
    if (! roleEnabled(true))
        return;
    est_fixture_t f;
    setupPeer(&f, true);
    twfRequire(! ww_quic_engine_ready(peer.engine), "pre-readiness fixture already completed handshake");
    sendApplication(&f, "queued");
    quic_context_t *context = quicGetContext(f.node, carrierLine(&f));
    twfRequire(lineInputCost(applicationLine(&f), true).charge == 0 &&
                   bufferqueueGetEntryCount(&context->application) == 1 &&
                   bufferbudgetGetUsage(&context->application_budget).bytes == 6,
               "pre-readiness write did not transfer from WW to the QUIC send budget");
    finishApplication(&f);
    twfRequire(! lineIsAlive(applicationLine(&f)) && lineIsAlive(carrierLine(&f)),
               "pre-readiness Finish did not separate application retirement from carrier drain");
    context = quicGetContext(f.node, carrierLine(&f));
    twfRequire(context->application_line == NULL && bufferbudgetGetUsage(&context->application_budget).bytes == 6,
               "retiring the application released an accepted send before QUIC was ready");
    waitForRetirement(&f);
    twfRequire(peer.length == 6 && memoryCompare(peer.bytes, "queued", 6) == 0 && peer.peer_fin,
               "pre-readiness Finish discarded previously accepted application bytes");
    destroyPeer(&f);
}

static void testCloseDeadlineAndShutdown(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        for (unsigned shutdown = 0; shutdown < 2; ++shutdown)
        {
            est_fixture_t f;
            setupQuic(&f, client != 0);
            openForCallbacks(&f);
            sendApplication(&f, "unacknowledged");
            finishApplication(&f);
            quic_tstate_t *state = tunnelGetState(f.node);
            twfRequire(state->workers[0].sessions != NULL && lineIsAlive(carrierLine(&f)),
                       "closing association was not retained independently of its application");
            if (shutdown)
            {
                f.node->onQuiesceRequest(f.node);
                twfBeginWorkerQuiesce(&f.env.worker);
                twfRequire(twfComponentTimers(f.env.loop) == 0, "quiescence retained a close timer");
                twfDrainWorkerDispatch(&f.env.worker);
                f.node->onWorkerStop(f.node, 0);
            }
            else
            {
                uint64_t started = ww_quic_now_us();
                while (state->workers[0].sessions != NULL && ww_quic_now_us() - started < 1000000)
                {
                    discard wloopProcessEvents(f.env.loop, 0);
                    wwSleepMS(1);
                }
                twfRequire(ww_quic_now_us() - started >= 200000 && ww_quic_now_us() - started < 900000,
                           "pre-readiness close exceeded its configured 300 ms deadline");
            }
            requireSettled(&f);
            twfRequire(f.up_finish_count == (client && ! shutdown) && f.down_finish_count == (! client && ! shutdown),
                       "deadline or worker drain delivered an unexpected Finish");
            destroyQuic(&f);
        }
    }
}

static void testClosedAdmission(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupQuic(&f, client != 0);
        f.node->onQuiesceRequest(f.node);
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(owned_line == NULL && f.init_count == 0 && f.down_finish_count == 1,
                   "closed QUIC admission created a companion or forwarded Init");
        destroyQuic(&f);

        setupQuic(&f, client != 0);
        twfBeginWorkerQuiesce(&f.env.worker);
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(owned_line == NULL && f.init_count == 0 && f.down_finish_count == 0 &&
                       ! lineTunnelIsAttached(f.line, f.node) && lineIsAlive(f.line),
                   "quiesced worker admitted a QUIC companion before the global request");
        f.node->onQuiesceRequest(f.node);
        twfDrainWorkerDispatch(&f.env.worker);
        ownerFinish(&f, f.line);
        f.node->onWorkerStop(f.node, 0);
        destroyQuic(&f);
    }
}

static void testTransportAdmission(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        const uint8_t expected     = client ? kAddressContextTransportTcp : kAddressContextTransportUdp;
        const uint8_t incompatible = kAddressContextTransportBoth ^ expected;

        est_fixture_t f;
        setupQuic(&f, client != 0);
        address_context_t *destination = lineGetDestinationAddressContext(f.line);
        addresscontextSetTransportOffer(destination, incompatible);
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(owned_line == NULL && f.init_count == 0 && f.down_finish_count == 1,
                   "QUIC accepted an incompatible borrowed transport");
        destroyQuic(&f);

        setupQuic(&f, client != 0);
        destination = lineGetDestinationAddressContext(f.line);
        addresscontextSetTransportOffer(destination, kAddressContextTransportBoth);
        tunnelNextUpstreamInit(f.prev, f.line);
        twfRequire(f.init_count == client && addresscontextGetTransportOffer(destination) == expected,
                   "QUIC did not select its borrowed transport from a flexible offer");
        abortCarrier(&f);
        destroyQuic(&f);
    }
}

static void finishOnResume(tunnel_t *t, line_t *l)
{
    requireCallbackSide(t, l);
    est_fixture_t *f = estContext(t);
    twfRequire(tunnelProduce(t, l, fixtureIsClient(f)) == kTunnelFlowProceed, "retry before application readiness");
    ++retries;
    sendApplication(f, "resumed");
    finishApplication(f);
}

static void testIdleResumeFinishReentry(void)
{
    for (unsigned client = 0; client < 2; ++client)
    {
        if (! roleEnabled(client != 0))
            continue;
        est_fixture_t f;
        setupPeer(&f, client != 0);
        handshakePeer(&f);
        carrierSignal(&f, client != 0, true);
        tunnel_t *source = client ? f.prev : f.next;
        if (client)
            source->onRetryUpstream = finishOnResume;
        else
            source->onRetryDownstream = finishOnResume;
        twfRequire(tunnelProduce(source, applicationLine(&f), client != 0) == kTunnelFlowWaiting,
                   "application production did not wait for the carrier");
        carrierSignal(&f, client != 0, false);
        twfRequire(retries == 1 && ! lineIsAlive(applicationLine(&f)),
                   "carrier release returned before the application retired");
        waitForRetirement(&f);
        twfRequire(peer.length == 7 && memoryCompare(peer.bytes, "resumed", 7) == 0 && peer.peer_fin,
                   "idle Resume stranded its queued payload or Finish");
        destroyPeer(&f);
    }
}

int main(void)
{
    TEST_RUN_CASE(testQuicDefaults);
    TEST_RUN_CASE(testDirectConstructorStrings);
    TEST_RUN_CASE(testInitAndSignals);
    TEST_RUN_CASE(testSplitLineContexts);
#if QUIC_TEST_HAS_CLIENT
    TEST_RUN_CASE(testWireFinishReentry);
    TEST_RUN_CASE(testPressureReentry);
#endif
    TEST_RUN_CASE(testBackloggedStartup);
    TEST_RUN_CASE(testPendingInputAfterCarrierLoss);
    TEST_RUN_CASE(testApplicationBudgets);
    TEST_RUN_CASE(testOpeningMarkerCharge);
    TEST_RUN_CASE(testInitFinishReentryBothRoles);
    TEST_RUN_CASE(testPumpContinuation);
    TEST_RUN_CASE(testDeadlineRearm);
    TEST_RUN_CASE(testLinkedAlarmExpiry);
    TEST_RUN_CASE(testQuiescenceBeforeOwnerDrain);
    TEST_RUN_CASE(testCarrierResourceEntries);
    TEST_RUN_CASE(testCarrierAllocationCharge);
    TEST_RUN_CASE(testCooperativeResourcePressure);
    TEST_RUN_CASE(testCarrierFlowUnderPressure);
    TEST_RUN_CASE(testCarrierPauseWithAck);
    TEST_RUN_CASE(testParkedCarrier);
    TEST_RUN_CASE(testReliableFinalReply);
    TEST_RUN_CASE(testServerOpeningBatch);
    TEST_RUN_CASE(testPeerFinish);
    TEST_RUN_CASE(testSlowReader);
    TEST_RUN_CASE(testPausedReaderDrain);
    TEST_RUN_CASE(testSplitApplicationWrite);
    TEST_RUN_CASE(testFinishBehindSendGate);
    TEST_RUN_CASE(testCarrierFinishWithParkedReply);
    TEST_RUN_CASE(testReceiveDrainLifecycle);
    TEST_RUN_CASE(testPausedReaderStop);
    TEST_RUN_CASE(testNestedFinalReply);
    TEST_RUN_CASE(testFinishBeforeReadiness);
    TEST_RUN_CASE(testCloseDeadlineAndShutdown);
    TEST_RUN_CASE(testClosedAdmission);
    TEST_RUN_CASE(testTransportAdmission);
    TEST_RUN_CASE(testIdleResumeFinishReentry);
    return 0;
}
