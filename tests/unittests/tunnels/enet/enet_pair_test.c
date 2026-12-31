/* CTest: waterwall.enet_pair_unit.
 * The real EnetClient and EnetServer tunnels in one chain between three fixture tunnels:
 *
 *     source -> EnetClient -> wire -> EnetServer -> service
 *
 * The fixture owns the application line and the UDP-facing carrier line, as a TCP listener and a UDP listener
 * would. EnetClient owns its transport line and EnetServer owns its service line. Worker timers are real; the
 * clock is replaced at link time, so time moves only when a test advances it. Covers line ownership and context,
 * transfer, Est mapping, every Finish path, Pause/Resume composition, the admission deadline, worker shutdown
 * with and without a finished handshake, and constructor errors. The whole list runs on two runtimes in one
 * process. Linux only: the clock is replaced with the linker's --wrap option. */

#include "EnetClient/interface.h"
#include "EnetServer/interface.h"

#include "enet_runtime.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/session_reader.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"

enum
{
    kMaxPackets = 8192,
    kChunk      = 16384
};

typedef struct packet_s
{
    sbuf_t  *buffer;
    unsigned direction; /* 0 = client to server, 1 = server to client */
} packet_t;

typedef struct fixture_s
{
    twf_payload_gate_t   write_gate;
    twf_session_reader_t source_reader, service_reader, transport_reader, carrier_reader;
    node_t          nodes[5];
    tunnel_t       *source, *client, *wire, *server, *service;
    tunnel_chain_t *chain;
    line_t         *app;          /* created and owned by the fixture */
    line_t         *transport;    /* created by EnetClient; the fixture holds a reference only */
    line_t         *carrier;      /* created and owned by the fixture */
    line_t         *service_line; /* created by EnetServer; the fixture holds a reference only */
    packet_t        queue[kMaxPackets];
    size_t          count_packets;
    size_t sent[2], received[2], received_at_finish[2]; /* 0 = toward the service, 1 = toward the application */
    unsigned        app_finishes, app_ests, app_pauses, app_resumes;
    unsigned        service_inits, service_finishes, service_pauses, service_resumes;
    unsigned        transport_finishes, carrier_finishes, carrier_ests;
    unsigned        wire_pauses[2], wire_resumes[2]; /* 0 = on the transport, 1 = on the carrier */
    unsigned        payload_calls[2];
    unsigned        reblock_after[2];
    bool            wire_read_paused[2];
    bool            pulse_on_wire_write[2];
    bool            finish_on_wire_write[2], finished_during_write[2];
    bool            defer_service_est;
    bool            fallback;
    bool            hold_wire; /* datagrams wait in the queue */
    bool            drop_wire; /* datagrams are lost */
    bool            expect_service_rearm;
} fixture_t;

static fixture_t *active;

static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    discard twfLinkedTurn(owner, line);
    if (owner == active->source)
        twfCheckReader(&active->source_reader, owner, line);
    else if (owner == active->service)
        twfCheckReader(&active->service_reader, owner, line);
    else
        twfCheckReader(line == active->carrier ? &active->carrier_reader : &active->transport_reader, owner, line);
}

static uint64_t   clock_us = 100000000ULL;
static unsigned   timers_at_start;
static unsigned   timer_resets;

bool __real_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    if (active && active->expect_service_rearm && timeout_ms == 50)
    {
        active->expect_service_rearm = false;
        enetRequire(! tunnelDispatchCanStartRoot(active->carrier),
                    "the service timer drove ENet outside its carrier callback");
    }
    ++timer_resets;
    return __real_wtimerReset(timer, timeout_ms);
}

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return clock_us;
}

static uint8_t patternByte(size_t offset)
{
    return (uint8_t) (offset * 29U + 17U);
}

static input_result_t checkPayload(unsigned direction, line_t *line, input_t *input)
{
    if (active->reblock_after[direction] && active->payload_calls[direction] == active->reblock_after[direction])
    {
        active->reblock_after[direction] = 0;
        return twfParkCurrentWrite(
            &active->write_gate, direction ? active->source : active->service, line, ! direction, input);
    }
    sbuf_t *payload = inputTake(input);
    ++active->payload_calls[direction];
    enetRequire(sbufGetHeadroom(payload) >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)),
                "a decoded payload lost its left padding");
    const uint8_t *bytes = sbufGetRawPtr(payload);
    for (size_t i = 0; i < sbufGetLength(payload); ++i)
    {
        enetRequire(bytes[i] == patternByte(active->received[direction] + i), "the stream changed or was reordered");
    }
    active->received[direction] += sbufGetLength(payload);
    lineReuseBuffer(line, payload);
    return kInputReady;
}

/* Fixture source: the owner of the application line. */

static void appFinish(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->source && line == active->app, "Finish reached a foreign application line");
    active->app_finishes += 1;
    active->received_at_finish[1] = active->received[1];
    if (active->finished_during_write[0])
        enetRequire(! lineIsAlive(active->transport), "application Finish ran before owned carrier retirement");
}

static void appEst(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->source && line == active->app, "Est reached a foreign application line");
    active->app_ests += 1;
}

static input_result_t appPayload(tunnel_t *t, line_t *line, input_t *input)
{
    enetRequire(t == active->source && line == active->app, "payload reached a foreign application line");
    return checkPayload(1, line, input);
}

static void appReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        discard t;
        discard line;
        active->app_pauses += 1;
        return;
    }

    // A pressure withdrawal from a sealed edge cannot resume production.
    if (tunnelCanSend(t, line, true))
        active->app_resumes += 1;
}

/* Fixture wire: stands where UdpConnector and UdpListener would be. */

static void queuePacket(unsigned direction, sbuf_t *packet)
{
    if (active->drop_wire)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), packet);
        return;
    }
    enetRequire(sbufGetLength(packet) + 28U <= 1500U, "a datagram exceeds the configured send MTU");
    enetRequire(active->count_packets < kMaxPackets, "the fixture wire overflowed");
    active->queue[active->count_packets++] = (packet_t) {.buffer = packet, .direction = direction};
}

static void flushWire(void)
{
    while (active->count_packets > 0 && ! active->hold_wire)
    {
        const size_t count = active->count_packets;
        packet_t    *batch = memoryAllocate(count * sizeof(*batch));
        memoryCopy(batch, active->queue, count * sizeof(*batch));
        active->count_packets = 0;
        for (size_t i = 0; i < count; ++i)
        {
            if (batch[i].direction == 0 && ! active->wire_read_paused[1] && active->carrier != NULL &&
                lineIsAlive(active->carrier))
            {
                tunnelNextUpstreamPayload(active->wire, active->carrier, batch[i].buffer);
            }
            else if (batch[i].direction == 1 && ! active->wire_read_paused[0] && active->transport != NULL &&
                     lineIsAlive(active->transport))
            {
                tunnelPrevDownstreamPayload(active->wire, active->transport, batch[i].buffer);
            }
            else
            {
                bufferpoolReuseBuffer(getWorkerBufferPool(0), batch[i].buffer);
            }
        }
        memoryFree(batch);
    }
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped);

static void wireInit(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->wire && active->transport == NULL && line != active->app,
                "the client did not split its borrowed application and its owned carrier");
    enetRequire(lineGetWID(line) == lineGetWID(active->app), "the client's carrier moved workers");
    enetRequire(addresscontextClassifyTransport(lineGetDestinationAddressContext(line)) == kAddressContextTransportUdp,
                "the client's carrier is not marked as UDP");
    enetRequire(addresscontextClassifyTransport(lineGetDestinationAddressContext(active->app)) ==
                    kAddressContextTransportTcp,
                "the application line is not marked as a stream");
    const address_context_t *app_dest     = lineGetDestinationAddressContext(active->app);
    const address_context_t *carrier_dest = lineGetDestinationAddressContext(line);
    enetRequire(addresscontextDestinationIsPinned(app_dest) && addresscontextIsResolverDns(app_dest),
                "the application lost its endpoint-specific routing flags");
    enetRequire(! addresscontextDestinationIsPinned(carrier_dest) && ! addresscontextIsResolverDns(carrier_dest),
                "the carrier inherited the application's endpoint-specific routing flags");
    enetRequire(linePrefersOrdinaryReadUpstream(line) == linePrefersOrdinaryReadUpstream(active->app) &&
                    linePrefersOrdinaryReadDownstream(line) == linePrefersOrdinaryReadDownstream(active->app) &&
                    lineIsFallback(line) == lineIsFallback(active->app) &&
                    lineHasPeerWriteShutdown(line) == lineHasPeerWriteShutdown(active->app),
                "the carrier lost application read or fallback state");
    enetRequire(line->routing_context.local_listener_port == 34567 && line->routing_context.peer_source_port == 45678,
                "the client's carrier lost the routing context");
    active->transport = line;
    twfOpenReader(&active->transport_reader, t, line, false, wireReads);
    lineRef(line);
    /* The UDP side: one incoming carrier line, owned here, opened toward the server. */
    active->carrier = twfObservedLine(t);
    addresscontextCopy(lineGetSourceAddressContext(active->carrier), lineGetSourceAddressContext(line));
    addresscontextCopy(lineGetDestinationAddressContext(active->carrier), lineGetDestinationAddressContext(line));
    active->carrier->routing_context.local_listener_port = 34567;
    active->carrier->routing_context.peer_source_port    = 45678;
    tunnelNextUpstreamInit(t, active->carrier);
    enetRequire(! lineTunnelIsAttached(active->carrier, active->server) && lineRunnableEventCount(active->carrier) == 1,
                "companion Init ran inside the wire callback");
    twfOpenReader(&active->carrier_reader, t, active->carrier, true, wireReads);
    enetRequire(active->service_inits == 0, "the server created a service line before the native handshake");
    if (lineIsAlive(line))
    {
        tunnelPrevDownstreamEst(t, line);
    }
}

static void wirePayload(tunnel_t *t, line_t *line, sbuf_t *packet, unsigned direction)
{
    enetRequire(t == active->wire && line == (direction ? active->carrier : active->transport),
                "wire Payload used a foreign line");
    if (! active->finish_on_wire_write[direction])
    {
        queuePacket(direction, packet);
        if (active->pulse_on_wire_write[direction])
        {
            active->pulse_on_wire_write[direction] = false;
            if (direction == 0)
            {
                tunnelHoldPressure(t, line, true);
                enetRequire(lineIsAlive(line), "the transport closed during Pause");
                tunnelReleaseUpstreamInput(t, line);
            }
            else
            {
                tunnelHoldPressure(t, line, false);
                enetRequire(lineIsAlive(line), "the carrier closed during Pause");
                tunnelReleaseDownstreamInput(t, line);
            }
        }
        return;
    }

    active->finish_on_wire_write[direction]  = false;
    active->finished_during_write[direction] = true;
    enetRequire(active->received[1U - direction] == 0, "the fixture reached the wire after delivering the tail");
    lineReuseBuffer(line, packet);
    tunnelCloseFrom(t, line);
    enetRequire(! lineCanStartWork(line, t), "wire still accepts work after local closure");
}

static input_result_t wireUp(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    wirePayload(t, line, packet, 0);
    return kInputReady;
}

static input_result_t wireDown(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    wirePayload(t, line, packet, 1);
    return kInputReady;
}

static void transportFinish(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->wire && line == active->transport, "Finish reached a foreign transport");
    active->transport_finishes += 1;
}

static void carrierFinish(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->wire && line == active->carrier, "Finish reached a foreign carrier");
    active->carrier_finishes += 1;
}

static void carrierEst(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->wire && line == active->carrier, "Est reached a foreign carrier");
    active->carrier_ests += 1;
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        discard        t;
        const unsigned side = line == active->carrier ? 1 : 0;
        active->wire_pauses[side] += 1;
        active->wire_read_paused[side] = true;
        return;
    }

    discard        t;
    const unsigned side = line == active->carrier ? 1 : 0;
    active->wire_resumes[side] += 1;
    active->wire_read_paused[side] = false;
    flushWire(); /* Submissions made here queue behind Resume. */
}

/* Fixture service: stands where TcpConnector would be. */

static void serviceReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        discard t;
        discard line;
        active->service_pauses += 1;
        return;
    }

    discard t;
    discard line;
    active->service_resumes += 1;
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->service && line != active->carrier && active->service_line == NULL,
                "the server reused the borrowed carrier as its service line");
    enetRequire(lineGetWID(line) == lineGetWID(active->carrier), "the service line moved workers");
    enetRequire(addresscontextClassifyTransport(lineGetDestinationAddressContext(line)) == kAddressContextTransportTcp,
                "the service line is not marked as a stream");
    enetRequire(line->routing_context.local_listener_port == 34567 && line->routing_context.peer_source_port == 45678,
                "the service line lost the routing context");
    active->service_line = line;
    twfOpenReader(&active->service_reader, t, line, false, serviceReads);
    lineRef(line);
    active->service_inits += 1;
    if (! active->defer_service_est)
        tunnelPrevDownstreamEst(t, line);
}

static input_result_t servicePayload(tunnel_t *t, line_t *line, input_t *input)
{
    enetRequire(t == active->service && line == active->service_line, "payload reached a foreign service line");
    return checkPayload(0, line, input);
}

static void serviceFinish(tunnel_t *t, line_t *line)
{
    enetRequire(t == active->service && line == active->service_line, "Finish reached a foreign service line");
    active->service_finishes += 1;
    active->received_at_finish[0] = active->received[0];
    if (active->finished_during_write[1])
        enetRequire(! lineTunnelIsAttached(active->carrier, active->server), "service Finish preceded carrier detach");
}

static const char kDefaultSettings[] = "{\"ping-interval-ms\":100,\"no-recv-timeout-ms\":2000,"
                                       "\"close-drain-timeout-ms\":1000,\"send-buffer-limit\":65536}";

static void setup(fixture_t *fixture, const char *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    active            = fixture;
    fixture->nodes[0] = (node_t) {.type = stringDuplicate("FixtureSource"), .flags = kNodeFlagChainHead};
    fixture->nodes[1] = nodeEnetClientGet();
    fixture->nodes[2] = (node_t) {.type = stringDuplicate("FixtureWire")};
    fixture->nodes[3] = nodeEnetServerGet();
    fixture->nodes[4] = (node_t) {.type = stringDuplicate("FixtureService"), .flags = kNodeFlagChainEnd};
    fixture->nodes[1].node_settings_json = cJSON_Parse(settings);
    fixture->nodes[3].node_settings_json = cJSON_Parse(settings);
    fixture->source                      = tunnelCreate(&fixture->nodes[0], 0, 0);
    fixture->client                      = fixture->nodes[1].createHandle(&fixture->nodes[1]);
    fixture->wire                        = tunnelCreate(&fixture->nodes[2], 0, 0);
    fixture->server                      = fixture->nodes[3].createHandle(&fixture->nodes[3]);
    fixture->service                     = tunnelCreate(&fixture->nodes[4], 0, 0);
    enetRequire(fixture->source && fixture->client && fixture->wire && fixture->server && fixture->service,
                "paired tunnel construction failed");
    fixture->source->fnFinishD   = appFinish;
    fixture->source->fnEstD      = appEst;
    fixture->source->fnPayloadD  = appPayload;
    fixture->wire->fnInitU       = wireInit;
    fixture->wire->fnPayloadU    = wireUp;
    fixture->wire->fnPayloadD    = wireDown;
    fixture->wire->fnFinishU     = transportFinish;
    fixture->wire->fnFinishD     = carrierFinish;
    fixture->wire->fnEstD        = carrierEst;
    fixture->service->fnInitU    = serviceInit;
    fixture->service->fnPayloadU = servicePayload;
    fixture->service->fnFinishU  = serviceFinish;
    tunnel_t *tunnels[]          = {fixture->source, fixture->client, fixture->wire, fixture->server, fixture->service};
    for (unsigned i = 1; i < ARRAY_SIZE(tunnels); ++i)
        tunnelBind(tunnels[i - 1], tunnels[i]);
    fixture->chain = twfChainCreate(tunnels, ARRAY_SIZE(tunnels), false);
}

static void openApp(void)
{
    active->app = twfObservedLine(active->source);
    enetRequire(addresscontextSetIpAddressPortProtocol(
                    lineGetSourceAddressContext(active->app), "127.0.0.2", 45678, IP_PROTO_TCP),
                "fixture source address setup failed");
    addresscontextDomainSetByString(lineGetDestinationAddressContext(active->app), "pair.fixture");
    addresscontextSetPort(lineGetDestinationAddressContext(active->app), 12345);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(active->app), IP_PROTO_TCP);
    addresscontextSetDestinationPinned(lineGetDestinationAddressContext(active->app), true);
    addresscontextSetResolverDns(lineGetDestinationAddressContext(active->app), true);
    if (active->fallback)
    {
        linePreferOrdinaryReadUpstream(active->app);
        lineMarkFallback(active->app);
        lineMarkPeerWriteShutdown(active->app);
    }
    active->app->routing_context.local_listener_port = 34567;
    active->app->routing_context.peer_source_port    = 45678;
    tunnelNextUpstreamInit(active->source, active->app);
    if (lineCanStartWork(active->app, active->source))
        twfOpenReader(&active->source_reader, active->source, active->app, true, appReads);
    flushWire();
}

static void advance(unsigned milliseconds)
{
    clock_us += (uint64_t) milliseconds * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    flushWire();
}

static bool pumpUntil(unsigned limit_ms, bool (*done)(void))
{
    flushWire();
    for (unsigned elapsed = 0; elapsed < limit_ms && ! done(); elapsed += 5)
    {
        advance(5);
    }
    return done();
}

static void sendBytes(unsigned direction, size_t size)
{
    line_t *line = direction ? active->service_line : active->app;
    enetRequire(line != NULL && lineIsAlive(line), "sending on a retired line");
    sbuf_t *payload = bufferpoolGetBestFit(lineGetBufferPool(line), size, 0);
    for (size_t i = 0; i < size; ++i)
    {
        sbufGetMutablePtr(payload)[i] = patternByte(active->sent[direction] + i);
    }
    sbufSetLength(payload, size);
    active->sent[direction] += size;
    if (direction)
    {
        tunnelPrevDownstreamPayload(active->service, line, payload);
    }
    else
    {
        tunnelNextUpstreamPayload(active->source, line, payload);
    }
    flushWire();
}

static void requireRetired(line_t *line, tunnel_t *tunnel, const char *message)
{
    if (line == NULL)
    {
        return;
    }
    enetRequire(! lineIsAlive(line), message);
    enetRequire(! lineTunnelIsAttached(line, tunnel), "participant survived close");
    twfReleaseObservedLine(line);
}

static void teardown(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    active->client->onQuiesceRequest(active->client, context);
    active->server->onQuiesceRequest(active->server, context);
    active->client->onWorkerQuiesce(active->client, 0, context);
    active->server->onWorkerQuiesce(active->server, 0, context);
    if (active->app != NULL && lineIsAlive(active->app))
    {
        tunnelCloseFrom(active->source, active->app);
        enetRequire(! lineIsAlive(active->app), "owner close did not retire both participants");
    }
    if (active->carrier != NULL && lineIsAlive(active->carrier))
    {
        tunnelCloseFrom(active->wire, active->carrier);
        enetRequire(! lineIsAlive(active->carrier), "owner close did not retire both participants");
    }
    active->client->onWorkerStop(active->client, 0, context);
    active->server->onWorkerStop(active->server, 0, context);
    for (size_t i = 0; i < active->count_packets; ++i)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), active->queue[i].buffer);
    }
    requireRetired(active->app, active->client, "the application line survived cleanup");
    requireRetired(active->transport, active->client, "the client's owned carrier survived cleanup");
    requireRetired(active->service_line, active->server, "the server's owned service line survived cleanup");
    requireRetired(active->carrier, active->server, "the borrowed carrier survived its owner's cleanup");
    twfChainDestroy(active->chain);
    tunnel_t *tunnels[] = {active->source, active->client, active->wire, active->server, active->service};
    for (unsigned i = 0; i < ARRAY_SIZE(tunnels); ++i)
    {
        tunnels[i]->onDestroy(tunnels[i], context);
    }
    for (unsigned i = 0; i < ARRAY_SIZE(active->nodes); ++i)
    {
        cJSON_Delete(active->nodes[i].node_settings_json);
        memoryFree(active->nodes[i].type);
    }
    active = NULL;
}

static bool serviceOpened(void)
{
    return active->service_inits == 1;
}

static bool transferDone(void)
{
    return active->received[0] == active->sent[0] && active->received[1] == active->sent[1];
}

static bool allFinished(void)
{
    return ! lineIsAlive(active->transport) && ! lineIsAlive(active->carrier) &&
           (active->service_line == NULL || ! lineIsAlive(active->service_line));
}

static bool appFinished(void)
{
    return active->app_finishes == 1;
}

static bool carrierFinished(void)
{
    return active->carrier_finishes == 1;
}

static bool appResumed(void)
{
    return active->app_resumes >= 1;
}

static void openPair(fixture_t *fixture, const char *settings)
{
    setup(fixture, settings);
    openApp();
    enetRequire(active->transport != NULL && active->carrier != NULL, "the client did not open its carrier");
    enetRequire(pumpUntil(500, serviceOpened), "the native handshake did not open a service line");
}

static void caseTransferAndOwnership(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    enetRequire(fixture.app_ests == 1, "the carrier's Est was not relayed once to the application");
    enetRequire(fixture.carrier_ests == 1, "the service line's Est was not relayed to the carrier");
    for (int i = 0; i < 12; ++i)
    {
        sendBytes(0, kChunk);
    }
    for (int i = 0; i < 6; ++i)
    {
        sendBytes(1, kChunk);
    }
    enetRequire(pumpUntil(3000, transferDone), "the transfer did not finish");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[0], 12 * (size_t) kChunk, "the service received less");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[1], 6 * (size_t) kChunk, "the application received less");
    enetRequire(fixture.app_finishes == 0 && fixture.service_finishes == 0, "a line was finished during transfer");
    teardown();
}

static void caseRepeatedEst(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.fallback                        = true;
    fixture.defer_service_est               = true;
    openApp();
    enetRequire(pumpUntil(500, serviceOpened), "the service did not open");
    tunnelPrevDownstreamEst(fixture.wire, fixture.transport);
    enetRequire(fixture.carrier_ests == 0, "server published readiness before service Est");
    sendBytes(0, 37);
    enetRequire(pumpUntil(500, transferDone), "application input waited for service Est");
    tunnelPrevDownstreamEst(fixture.service, fixture.service_line);
    tunnelPrevDownstreamEst(fixture.service, fixture.service_line);
    enetRequire(fixture.app_ests == 1 && fixture.carrier_ests == 1,
                "repeated or reentrant transport readiness notified an association twice");
    teardown();
}

static void refuseService(tunnel_t *service, line_t *line)
{
    serviceInit(service, line);
    tunnelCloseFrom(service, line);
    enetRequire(! lineCanStartWork(line, service), "refused service still admits input");
}

static void caseServiceInitRefusal(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.defer_service_est = true;
    fixture.service->fnInitU  = refuseService;
    openApp();
    enetRequire(pumpUntil(500, serviceOpened) && pumpUntil(3000, allFinished),
                "rejected service did not retire the connection");
    enetRequire(fixture.carrier_ests == 0 && fixture.service_finishes == 0 && fixture.app_finishes == 1,
                "service refusal published readiness, reflected Finish or stranded the application");
    teardown();
}

static void finishApplication(unsigned direction)
{
    line_t   *application = direction ? active->service_line : active->app;
    tunnel_t *owner       = direction ? active->service : active->source;
    tunnelCloseFrom(owner, application);
    enetRequire(! lineCanStartWork(application, owner), "owner still accepts new work after close");
}

static void caseLiveReaderPause(void)
{
    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
    {
        openPair(&fixture, kDefaultSettings);
        line_t   *application = side ? fixture.service_line : fixture.app;
        tunnel_t *reader      = side ? fixture.service : fixture.source;
        tunnelHoldPressure(reader, application, side != 0);

        /* Park a real reply before filling the reverse send window. Its
         * ACKs have to get past the waiting stream without any new reads. */
        sendBytes(! side, kChunk);
        sendBytes(side, 5U * kChunk);
        advance(50);
        enetRequire(fixture.received[side] == fixture.sent[side] &&
                        (side ? fixture.service_resumes : fixture.app_resumes) == 1,
                    "a slow ENet reader blocked the reverse ACKs");
        enetRequire(! fixture.wire_pauses[side] && ! fixture.received[! side],
                    "a paused ENet reader stopped carrier input or accepted a reply");

        /* The sender can disconnect once the transport ACKs its data.
         * The reader must get the earlier reply before seeing Finish. */
        finishApplication(! side);
        advance(50);
        enetRequire(lineCanStartWork(application, reader) && ! fixture.received[! side],
                    "peer disconnect overtook a paused ENet reader");
        tunnelReleaseInput(reader, application, side != 0);
        enetRequire(pumpUntil(500, allFinished) && fixture.received_at_finish[! side] == kChunk,
                    "a pending ENet reply was lost before peer Finish");
        teardown();
    }
}

static void caseFinishWithPausedReader(void)
{
    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
    {
        openPair(&fixture, kDefaultSettings);
        if (side == 0)
        {
            tunnelHoldPressure(fixture.source, fixture.app, false);
        }
        else
        {
            tunnelHoldPressure(fixture.service, fixture.service_line, true);
        }
        enetRequire(! fixture.wire_read_paused[side], "a paused reader stopped its carrier");

        /* Hold the first reliable window on the wire. ACKs for both
         * windows must reach ENet after the stream slot detaches. */
        fixture.hold_wire = true;
        sendBytes(side, 5U * kChunk);
        fixture.hold_wire = false;
        finishApplication(side);
        enetRequire(! fixture.wire_resumes[side], "application Finish toggled carrier reads");
        enetRequire(pumpUntil(500, allFinished), "the healthy peer did not complete the graceful close");
        enetRequire(fixture.received_at_finish[side] == fixture.sent[side],
                    "a paused close lost accepted stream bytes or finished before delivery");
        teardown();
    }
}

static void caseApplicationFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    for (int i = 0; i < 4; ++i)
    {
        sendBytes(0, kChunk);
    }
    /* The application detaches. Its carrier retains already accepted bytes until acknowledged. */
    tunnelCloseFrom(fixture.source, fixture.app);
    enetRequire(! lineIsAlive(fixture.app), "owner close did not retire both participants");

    enetRequire(pumpUntil(3000, allFinished), "the close did not retire every line");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[0], 4 * (size_t) kChunk, "bytes sent before Finish were lost");
    enetRequire(fixture.app_finishes == 0, "Finish was reflected to the application's owner");
    enetRequire(fixture.service_finishes == 1, "the service did not hear the close exactly once");
    enetRequire(fixture.carrier_finishes == 1, "the server did not finish its carrier toward the owner");
    enetRequire(fixture.transport_finishes == 1, "the client did not finish its carrier toward the next node");
    teardown();
}

static void caseServiceFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    for (int i = 0; i < 4; ++i)
    {
        sendBytes(1, kChunk);
    }
    /* Outside dispatch, close drains this unblocked service line at the boundary. */
    tunnelCloseFrom(fixture.service, fixture.service_line);
    enetRequire(! lineIsAlive(fixture.service_line), "the server kept its owned service line alive after Finish");
    enetRequire(pumpUntil(3000, appFinished), "the application was not finished after the peer closed");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[1], 4 * (size_t) kChunk, "bytes sent before Finish were lost");
    enetRequire(pumpUntil(3000, allFinished), "the close did not retire every line");
    enetRequire(fixture.service_finishes == 0, "Finish was reflected to the service's neighbour");
    enetRequire(fixture.carrier_finishes == 1 && fixture.transport_finishes == 1, "a carrier was not finished once");
    teardown();
}

static void caseCarrierFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    /* The UDP owner finishes the borrowed carrier: the server aborts at once and reflects nothing. */
    tunnelCloseFrom(fixture.wire, fixture.carrier);
    enetRequire(! lineIsAlive(fixture.carrier), "owner close did not retire both participants");
    enetRequire(fixture.service_finishes == 1 && ! lineIsAlive(fixture.service_line),
                "the service line was not finished and destroyed with its carrier");
    enetRequire(fixture.carrier_finishes == 0, "Finish was reflected to the carrier's owner");

    /* The other wire slot now closes the independent client transport. */
    tunnelCloseFrom(fixture.wire, fixture.transport);
    enetRequire(! lineIsAlive(fixture.transport), "the client kept its owned carrier alive after Finish");
    enetRequire(fixture.app_finishes == 1, "the application was not finished with its carrier");
    enetRequire(fixture.transport_finishes == 0, "Finish was reflected to the carrier's neighbour");
    teardown();
}

static void caseCarrierFinishDuringWrite(void)
{
    static fixture_t fixture;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openPair(&fixture, kDefaultSettings);
        fixture.hold_wire = true;
        sendBytes(direction, 31);
        sendBytes(direction, 577);
        enetRequire(fixture.count_packets == 2 && fixture.queue[0].direction == direction &&
                        fixture.queue[1].direction == direction,
                    "the fixture did not capture two reliable datagrams");

        /* Admit the later datagram first. The missing reliable message makes both ready together. */
        packet_t first        = fixture.queue[0];
        fixture.queue[0]      = fixture.queue[1];
        fixture.count_packets = 1;
        fixture.hold_wire     = false;
        flushWire();
        enetRequire(fixture.received[direction] == 0, "the later message escaped the reliable receive queue");

        /* Lose the receiver's carrier during its outgoing ACK, before staged stream callbacks run. */
        fixture.finish_on_wire_write[1U - direction] = true;
        fixture.queue[0]                             = first;
        fixture.count_packets                        = 1;
        flushWire();
        enetRequire(fixture.finished_during_write[1U - direction], "the receiver did not write during input");
        enetRequire(fixture.received_at_finish[direction] == fixture.sent[direction],
                    "Finish overtook the already decoded reliable tail");
        enetRequire(fixture.app_finishes == direction && fixture.service_finishes == 1U - direction,
                    "carrier loss did not finish its connected stream exactly once");
        enetRequire(! lineIsAlive(direction ? fixture.app : fixture.service_line),
                    "the finished stream owner kept its exact line alive");
        enetRequire(fixture.transport_finishes == 0 && fixture.carrier_finishes == 0,
                    "carrier loss reflected Finish or closed the independent peer's carrier");
        teardown();
    }
}

static void caseCarrierFinishWithQueuedInput(void)
{
    static fixture_t fixture;
    enum
    {
        kBlockedWrite,
        kPauseReader,
        kResumeBeforeFinish,
        kReverseWrite,
        kExpireDrain,
        kCancelReader
    };
    for (unsigned action = kBlockedWrite; action <= kCancelReader; ++action)
        for (unsigned direction = 0; direction < 2; ++direction)
        {
            openPair(&fixture, kDefaultSettings);
            line_t   *application = direction ? fixture.app : fixture.service_line;
            line_t   *carrier     = direction ? fixture.transport : fixture.carrier;
            tunnel_t *reader      = direction ? fixture.source : fixture.service;

            /* The first message parks in WW. ENet stages the second and
             * third datagrams without combining separate handoffs. */
            fixture.hold_wire = true;
            for (unsigned i = 0; i < 3; ++i)
                sendBytes(direction, 47);
            enetRequire(fixture.count_packets == 3, "the fixture did not capture three separate messages");
            fixture.hold_wire = false;
            wloopEnterOperation();
            flushWire();
            twfParkPayload(&fixture.write_gate, reader, application, ! direction);
            wloopLeaveOperation(getWorkerLoop(0));
            enetRequire(lineQueuedCost(application, ! direction).bytes == 47 && ! fixture.received[direction],
                        "the first message did not park alone at the reader");

            buffer_budget_t budget;
            if (action == kPauseReader)
            {
                /* Only one handoff fits, including after the reader resumes. */
                bufferbudgetInit(&budget, (buffer_budget_cost_t) {.bytes = 47, .charge = SIZE_MAX});
                enetRequire(lineTryRebindBudget(reader, application, ! direction, &budget, SIZE_MAX),
                            "could not limit the application to one message");
            }
            if (action == kResumeBeforeFinish)
            {
                twfReholdBeforeReplay(&fixture.write_gate);
                enetRequire(! fixture.wire_resumes[! direction], "Resume overtook the parked write");
            }
            if (action == kReverseWrite)
            {
                /* The reverse write can finish while the reader is parked. */
                sendBytes(! direction, 1);
                fixture.reblock_after[direction] = 2;
            }
            tunnelCloseFrom(fixture.wire, carrier);
            enetRequire(lineCanStartWork(application, reader) && ! fixture.received[direction],
                        "carrier Finish bypassed or canceled the blocked reader");
            if (action == kCancelReader)
                tunnelFailLine(reader, application);
            else if (action == kExpireDrain)
            {
                clock_us = twfCloseDeadlineMS(carrier) * 1000;
                twfReleasePayload(&fixture.write_gate);
            }
            else if (action == kPauseReader)
            {
                tunnelHoldPressure(reader, application, ! direction);
                enetRequire(fixture.received[direction] == 47 && lineCanStartWork(application, reader),
                            "replaying the queued write released producer pressure");
                twfReleasePayload(&fixture.write_gate);
                bufferbudgetAssertEmpty(&budget);
            }
            else
                twfReleasePayload(&fixture.write_gate);
            if (action == kReverseWrite)
            {
                enetRequire(fixture.received[direction] == 94 && lineQueuedCost(application, ! direction).bytes == 47,
                            "the reader did not reblock the last handoff");
                enetRequire(! lineIsAlive(carrier) && fixture.received[! direction] == 1,
                            "the parked reader blocked the reverse write or kept the carrier alive");
                twfReleasePayload(&fixture.write_gate);
            }
            enetRequire(! lineIsAlive(carrier) && ! lineIsAlive(application) && ! fixture.wire_resumes[! direction] &&
                            ! fixture.carrier_finishes && ! fixture.transport_finishes,
                        "the receive drain survived or reflected a callback to the departed carrier");
            if (action == kExpireDrain)
                enetRequire(carrier->aborting && application->aborting && fixture.received[direction] <= 47 &&
                                ! fixture.app_finishes && ! fixture.service_finishes,
                            "an expired drain released a private reply");
            else if (action == kCancelReader)
                enetRequire(application->aborting && ! fixture.received[direction] && ! fixture.app_finishes &&
                                ! fixture.service_finishes,
                            "a canceled reader received data or Finish");
            else
                enetRequire(! application->aborting && fixture.received_at_finish[direction] == 141 &&
                                fixture.app_finishes == direction && fixture.service_finishes == 1U - direction,
                            "carrier Finish lost an admitted message or did not finish its reader exactly once");
            teardown();
        }
}

static void closeReaderAndAbortCarrier(void *userdata)
{
    const unsigned direction = *(const unsigned *) userdata;
    line_t        *reader    = direction ? active->app : active->service_line;
    tunnel_t      *node      = direction ? active->client : active->server;
    /* A parked upload orders Finish behind it. The carrier can abort
     * while the session is still attached but its reader is gone. */
    (direction ? tunnelHoldUpstreamInput : tunnelHoldDownstreamInput)(node, reader);
    sendBytes(1U - direction, 1);
    finishApplication(1U - direction);
    enetRequire(lineCanStartWork(reader, node) && ! tunnelOutputOpen(node, reader, ! direction),
                "expected the reader to leave before Finish reached the session");
    tunnelFailLine(active->wire, direction ? active->transport : active->carrier);
}

typedef enum
{
    kCarrierFinish,
    kCarrierEOF,
    kCarrierAbort,
    kReaderClosesFirst
} carrier_loss_t;

static void checkPausedCarrierLoss(carrier_loss_t ending)
{
    static fixture_t fixture;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openPair(&fixture, kDefaultSettings);
        fixture.hold_wire = true;
        sendBytes(direction, 47);
        enetRequire(fixture.count_packets == 1 && fixture.queue[0].direction == direction,
                    "the fixture did not capture the required datagram");
        sbuf_t *packet = fixture.queue[--fixture.count_packets].buffer;
        line_t *carrier = direction ? fixture.transport : fixture.carrier;
        if (ending == kCarrierEOF)
            twfParkPayload(&fixture.write_gate, fixture.wire, carrier, direction);
        // Deliver an already received datagram after the consumer imposed pressure.
        if (direction)
        {
            tunnelHoldPressure(fixture.source, fixture.app, false);
            tunnelPrevDownstreamPayload(fixture.wire, fixture.transport, packet);
        }
        else
        {
            tunnelHoldPressure(fixture.service, fixture.service_line, true);
            tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, packet);
        }
        line_t *application = direction ? fixture.app : fixture.service_line;
        if (ending == kReaderClosesFirst)
        {
            wloop_deferred_t wake = {0};
            enetRequire(wloopDefer(getWorkerLoop(0), &wake, closeReaderAndAbortCarrier, &direction),
                        "could not schedule simultaneous closes");
            discard wloopProcessEvents(getWorkerLoop(0), 0);
            enetRequire(! wloopDeferPending(&wake), "simultaneous closes did not run");
        }
        else if (ending == kCarrierAbort)
            tunnelFailLine(fixture.wire, carrier);
        else if (ending == kCarrierEOF)
        {
            // The carrier stops reading while its writer still owes the ACK.
            // Application Resume must survive the wait for carrier Finish.
            tunnel_drain_t write = {0};
            enetRequire(tunnelReceiverPayloadPending(fixture.wire, carrier, direction) &&
                            tunnelRetainDrain(fixture.wire, carrier, &write),
                        "expected a parked ACK");
            tunnelCloseAfterInput(fixture.wire, carrier, direction);
            (direction ? tunnelReleaseDownstreamInput
                       : tunnelReleaseUpstreamInput)(direction ? fixture.source : fixture.service, application);
            enetRequire(tunnelRunDrain(&write, twfReleaseSessionWrite, &fixture.write_gate), "lost carrier write wake");
        }
        else
        {
            tunnelCloseFrom(fixture.wire, carrier);
            tunnel_t *reader = direction ? fixture.source : fixture.service;
            enetRequire(lineCanStartWork(application, reader) && ! fixture.received[direction],
                        "ordinary carrier Finish failed to wait for the paused reader");
            (direction ? tunnelReleaseDownstreamInput : tunnelReleaseUpstreamInput)(reader, application);
        }
        const bool orderly = ending == kCarrierFinish || ending == kCarrierEOF;
        enetRequire(! lineIsAlive(carrier) && carrier->aborting != orderly,
                    "the carrier closed through the wrong path");
        enetRequire(! lineIsAlive(application) && application->aborting == (ending == kCarrierAbort),
                    "carrier loss must fail only a reader still owed the retained bytes");
        if (orderly)
            enetRequire(fixture.received_at_finish[direction] == 47 && fixture.app_finishes == direction &&
                            fixture.service_finishes == 1U - direction && ! fixture.wire_resumes[! direction],
                        "Resume lost the held message or restarted the departed carrier");
        else
            enetRequire(! fixture.received[direction] && ! fixture.app_finishes && ! fixture.service_finishes,
                        "forced carrier cleanup delivered data or Finish");
        teardown();
    }
}

static void casePausedCarrierLoss(void)
{
    checkPausedCarrierLoss(kCarrierFinish);
    checkPausedCarrierLoss(kCarrierEOF);
    checkPausedCarrierLoss(kCarrierAbort);
    checkPausedCarrierLoss(kReaderClosesFirst);
}

static void casePressure(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    /* A full stream reader leaves the reverse ACK path open. */
    tunnelHoldPressure(fixture.source, fixture.app, false);
    tunnelReleaseDownstreamInput(fixture.source, fixture.app);
    enetRequire(! fixture.wire_pauses[0] && ! fixture.wire_resumes[0],
                "application pressure reached the client's carrier");
    tunnelHoldPressure(fixture.service, fixture.service_line, true);
    tunnelReleaseUpstreamInput(fixture.service, fixture.service_line);
    enetRequire(! fixture.wire_pauses[1] && ! fixture.wire_resumes[1], "service pressure reached the server's carrier");
    /* A full carrier pauses the producer on the application side. */
    tunnelHoldPressure(fixture.wire, fixture.transport, true);
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    enetRequire(fixture.app_pauses == 1 && fixture.app_resumes == 1, "carrier pressure did not reach the application");
    tunnelHoldPressure(fixture.wire, fixture.carrier, false);
    tunnelReleaseDownstreamInput(fixture.wire, fixture.carrier);
    enetRequire(fixture.service_pauses == 1 && fixture.service_resumes == 1,
                "carrier pressure did not reach the service");

    /* Two reasons at once. Five chunks above a 65536-byte limit start the client's own hold. */
    fixture.hold_wire = true;
    for (int i = 0; i < 5; ++i)
    {
        sendBytes(0, kChunk);
    }
    enetRequire(fixture.app_pauses == 2, "the local send hold did not pause the application");
    tunnelHoldPressure(fixture.wire, fixture.transport, true);
    enetRequire(fixture.app_pauses == 2, "a second reason paused the application again");
    sendBytes(0, 37);
    enetRequire(tunnelReceiverPayloadPending(fixture.client, fixture.app, true) &&
                    lineQueuedCost(fixture.app, true).bytes == 37 &&
                    lineInputCost(fixture.app, true).charge == lineQueuedCost(fixture.app, true).charge,
                "a later write entered the session during native pressure");
    /* Acknowledgements clear the local hold, but the carrier is still paused. */
    fixture.hold_wire = false;
    enetRequire(pumpUntil(3000, transferDone), "held bytes were not delivered");
    enetRequire(fixture.app_resumes == 1, "clearing the local hold released the carrier's pause");
    enetRequire(lineInputCost(fixture.app, true).charge == 0,
                "acknowledged writes retained application input during carrier pressure");
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    enetRequire(pumpUntil(100, appResumed) && fixture.app_resumes == 2,
                "the application was not resumed once both reasons cleared");
    teardown();
}

/* Reversing from Est, Init or payload queues the whole burst. No Pause may interrupt the source callback.
 * Nine unacknowledged writes cross the default 512 KiB soft threshold. */
static void submitBurst(unsigned direction)
{
    const size_t write_size = 64U * 1024U;
    while (active->sent[direction] < 9U * write_size)
        sendBytes(direction, write_size);
    enetRequire((direction ? active->service_pauses : active->app_pauses) == 0,
                "flow control interrupted the active producer");
}

static void caseLinkedTimerExpiry(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    sendBytes(0, 5U * kChunk);
    sendBytes(0, 37);
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 25;
    finishApplication(0);
    GSTATE.line_close_timeout_ms = previous;
    enetRequire(tunnelReceiverPayloadPending(fixture.client, fixture.app, true) && fixture.count_packets != 0,
                "expected an in-flight batch with the final write behind the ENet send gate");
    const size_t packets = fixture.count_packets;
    advance(25);
    enetRequire(! lineIsAlive(fixture.app) && fixture.app->aborting && ! lineIsAlive(fixture.transport) &&
                    fixture.count_packets == packets,
                "ENet service timer continued an expired application");
    teardown();
}

static void caseSendThreshold(void)
{
    static fixture_t fixture;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openPair(&fixture, "{}");
        fixture.hold_wire = true;
        for (unsigned i = 0; i < 9; ++i)
        {
            sendBytes(direction, 64U * 1024U);
            enetRequire((direction ? fixture.service_pauses : fixture.app_pauses) == (i == 8 ? 1U : 0U),
                        "send pressure crossed at the wrong write");
        }
        fixture.hold_wire = false;
        enetRequire(pumpUntil(3000, transferDone), "threshold burst did not arrive");
        enetRequire((direction ? fixture.service_resumes : fixture.app_resumes) == 1,
                    "acknowledgements did not release the send hold once");
        teardown();
    }
}

static void appEstWithBurst(tunnel_t *t, line_t *line)
{
    appEst(t, line);
    submitBurst(0);
}

static void serviceInitWithBurst(tunnel_t *t, line_t *line)
{
    serviceInit(t, line);
    submitBurst(1);
}

static void caseStartupPressure(void)
{
    static fixture_t fixture;
    setup(&fixture, "{}");
    fixture.source->fnEstD   = appEstWithBurst;
    fixture.service->fnInitU = serviceInitWithBurst;
    fixture.hold_wire        = true;
    openApp();
    /* A carrier hold predating the service is delivered behind service Init. */
    tunnelHoldPressure(fixture.wire, fixture.carrier, false);
    fixture.hold_wire = false;
    enetRequire(pumpUntil(500, serviceOpened) && pumpUntil(3000, transferDone), "startup bytes did not arrive");
    enetRequire(fixture.service_resumes == 0, "the server lost the carrier's hold during startup");
    tunnelReleaseDownstreamInput(fixture.wire, fixture.carrier);
    enetRequire(fixture.app_pauses == 1 && fixture.service_pauses == 1 && fixture.app_resumes == 1 &&
                    fixture.service_resumes == 1,
                "moving waiting writes into the driver toggled pressure");
    enetRequire(fixture.app_finishes == 0 && fixture.service_finishes == 0, "a startup burst closed the stream");
    teardown();
}

static input_result_t serviceReplyWithBurst(tunnel_t *t, line_t *line, input_t *input)
{
    servicePayload(t, line, input);
    submitBurst(1);
    return kInputReady;
}

static void casePressureDuringPayload(void)
{
    static fixture_t fixture;
    openPair(&fixture, "{}");
    fixture.service->fnPayloadU = serviceReplyWithBurst;
    /* Leave one write unacknowledged. Eight more in a nested reply should now trigger Pause. */
    fixture.drop_wire = true;
    sendBytes(1, 64U * 1024U);
    fixture.drop_wire = false;
    sendBytes(0, 1);
    enetRequire(pumpUntil(3000, transferDone), "the nested reply did not survive retransmission");
    enetRequire(fixture.service_pauses == 1 && fixture.service_resumes == 1,
                "pressure ignored waiting or unacknowledged bytes");
    teardown();
}

static void caseCarrierResumeDuringEmit(void)
{
    static fixture_t fixture;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openPair(&fixture, "{\"send-buffer-limit\":4096}");
        fixture.hold_wire                      = true;
        fixture.pulse_on_wire_write[direction] = true;
        sendBytes(direction, kChunk);
        enetRequire(! fixture.pulse_on_wire_write[direction], "the carrier did not pause and resume during output");
        enetRequire((direction ? fixture.service_pauses : fixture.app_pauses) == 1 &&
                        (direction ? fixture.service_resumes : fixture.app_resumes) == 0,
                    "the carrier resumed a producer before its outstanding write was acknowledged");
        fixture.hold_wire = false;
        enetRequire(pumpUntil(500, transferDone), "the outstanding write did not arrive");
        enetRequire((direction ? fixture.service_resumes : fixture.app_resumes) == 1,
                    "the producer did not resume exactly once after acknowledgement");
        teardown();
    }
}

static void caseRecoveredBurst(void)
{
    static fixture_t fixture;
    openPair(&fixture, "{}");
    /* One worker turn, one service deadline. Delay the first datagram so all bytes become ready together. */
    fixture.hold_wire = true;
    timer_resets      = 0;
    for (unsigned i = 0; i < 1000; ++i)
    {
        sendBytes(0, 1);
    }
    const unsigned burst_resets = timer_resets;
    enetRequire(fixture.count_packets == 1000, "expected one datagram per write");
    packet_t first    = fixture.queue[0];
    fixture.queue[0]  = fixture.queue[--fixture.count_packets];
    fixture.hold_wire = false;
    flushWire();
    enetRequire(fixture.received[0] == 0, "stream data escaped before the missing datagram");
    fixture.queue[fixture.count_packets++] = first;
    flushWire();
    enetRequire(transferDone(), "gap recovery delayed or lost decoded bytes");
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, fixture.payload_calls[0], 1, "tiny messages used separate payload buffers");
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, burst_resets, 1, "writes rescheduled the same service deadline");
    teardown();
}

static void caseAdmissionDeadline(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    /* A 2 s maintenance timer rounds down to the 100 ms boundary. It must rearm for the last 50 ms. */
    advance(150U - (unsigned) (clock_us / 1000U % 100U));
    fixture.drop_wire = true;
    openApp();
    fixture.expect_service_rearm = true;
    advance(1950);
    enetRequire(! fixture.expect_service_rearm, "the early service wake did not rearm the final 50 ms");
    enetRequire(fixture.carrier_finishes == 0, "the server gave up before no-recv-timeout-ms");
    advance(50);
    enetRequire(carrierFinished(), "a carrier without a native connection was not finished");
    enetRequire(fixture.service_inits == 0, "a service line was created without a native connection");
    /* The client's connect request uses ENet's maximum timeout plus event-loop service delay. */
    enetRequire(pumpUntil(2500, appFinished), "the client's failed connect did not finish the application");
    enetRequire(! lineIsAlive(fixture.transport) && fixture.transport_finishes == 1,
                "the client's carrier was not finished and destroyed");
    teardown();
}

static void caseIgnoredInputKeepsServiceDeadline(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    sendBytes(0, 1);
    sendBytes(1, 1);
    const size_t initial_packets = fixture.count_packets;

    /* The 10 ms protocol timer must still run between application and carrier callbacks that do no work. */
    for (unsigned elapsed = 0; elapsed < 2010 && ! allFinished(); elapsed += 5)
    {
        if (lineIsAlive(fixture.app))
        {
            sendBytes(0, 0);
        }
        if (lineIsAlive(fixture.carrier))
        {
            const size_t size   = elapsed % 10 == 0 ? 0 : 4097;
            sbuf_t      *packet = bufferpoolGetBestFit(lineGetBufferPool(fixture.carrier), size, 0);
            sbufSetLength(packet, size);
            tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, packet);
        }
        advance(5);
    }
    enetRequire(fixture.count_packets > initial_packets, "ignored input prevented retransmission");
    enetRequire(fixture.app_finishes == 1 && fixture.service_finishes == 1,
                "ignored input postponed the unanswered-command timeout");
    teardown();
}

/* Worker stop while the native handshake is in flight: the client waits for an answer to its connect request, and
 * the server has answered a carrier that has no service line yet. */
static void caseWorkerStopDuringHandshake(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    openApp();
    enetRequire(fixture.transport != NULL && fixture.carrier != NULL, "the client did not open its carrier");
    enetRequire(fixture.count_packets == 1 && fixture.queue[0].direction == 0,
                "the client did not send exactly one connect request");
    /* Give the server the request and keep its answer on the wire. */
    sbuf_t *request       = fixture.queue[0].buffer;
    fixture.count_packets = 0;
    tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, request);
    enetRequire(fixture.count_packets >= 1 && fixture.queue[0].direction == 1,
                "the server did not answer the connect request");
    enetRequire(fixture.service_inits == 0, "the server created a service line before the native handshake");
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    fixture.client->onQuiesceRequest(fixture.client, context);
    fixture.server->onQuiesceRequest(fixture.server, context);
    fixture.client->onWorkerQuiesce(fixture.client, 0, context);
    fixture.server->onWorkerQuiesce(fixture.server, 0, context);
    enetRequire(twfComponentTimers(getWorkerLoop(0)) == timers_at_start,
                "worker quiescence left a handshake timer attached");
    fixture.client->onWorkerStop(fixture.client, 0, context);
    fixture.server->onWorkerStop(fixture.server, 0, context);
    enetRequire(! lineIsAlive(fixture.transport) && fixture.transport_finishes == 1,
                "the client's carrier survived a stop during the handshake");
    enetRequire(fixture.app_finishes == 1 && fixture.carrier_finishes == 1,
                "a borrowed line's owner was not told at a stop during the handshake");
    enetRequire(fixture.service_inits == 0 && fixture.service_finishes == 0,
                "a stop during the handshake created or finished a service line");
    teardown();
}

static void caseConstructorErrors(void)
{
    static const char *invalid[] = {
        "{\"send-mtu\":100}", "{\"carrier-queue-limit\":0}", "{\"ping-interval-ms\":\"x\"}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        node_t nodes[2] = {nodeEnetClientGet(), nodeEnetServerGet()};
        for (size_t n = 0; n < 2; ++n)
        {
            nodes[n].node_settings_json = cJSON_Parse(invalid[i]);
            enetRequire(nodes[n].node_settings_json != NULL, "fixture JSON failed to parse");
            enetRequire(nodes[n].createHandle(&nodes[n]) == NULL, "invalid settings built a tunnel");
            cJSON_Delete(nodes[n].node_settings_json);
            memoryFree(nodes[n].type);
        }
    }
    node_t    node   = nodeEnetServerGet();
    tunnel_t *tunnel = node.createHandle(&node);
    enetRequire(tunnel != NULL, "a node without settings was refused");
    tunnel->onDestroy(tunnel, wwLifecycleStartupRollback());
    memoryFree(node.type);
}

static bool pumpUntilWithin(bool (*done)(void), unsigned timeout_ms)
{
    return pumpUntil(timeout_ms, done);
}

#include "fixtures/protocols/reliable_pair_cases.h"

int main(void)
{
    /* Two runtimes in one process: nothing of the first may be needed by, or left for, the second. */
    for (int runtime = 0; runtime < 2; ++runtime)
    {
        enetRuntimeStart();
        timers_at_start = twfComponentTimers(getWorkerLoop(0));
        TEST_RUN_CASE(caseLiveReaderPause);
        TEST_RUN_CASE(caseIncompatibleOffers);
        TEST_RUN_CASE(caseCarrierInitRefusal);
        TEST_RUN_CASE(caseCarrierResumeRevoked);
        TEST_RUN_CASE(caseFinishBehindSendGate);
        TEST_RUN_CASE(caseLinkedTimerExpiry);
        TEST_RUN_CASE(caseParkedCarrier);
        TEST_RUN_CASE(caseParkedService);
        TEST_RUN_CASE(caseTerminalHandoff);
        TEST_RUN_CASE(caseTransferAndOwnership);
        TEST_RUN_CASE(caseRepeatedEst);
        TEST_RUN_CASE(caseServiceInitRefusal);
        TEST_RUN_CASE(caseFinishWithPausedReader);
        TEST_RUN_CASE(caseApplicationFinish);
        TEST_RUN_CASE(caseServiceFinish);
        TEST_RUN_CASE(caseCarrierFinish);
        TEST_RUN_CASE(caseCarrierFinishDuringWrite);
        TEST_RUN_CASE(caseCarrierFinishWithQueuedInput);
        TEST_RUN_CASE(casePausedCarrierLoss);
        TEST_RUN_CASE(casePressure);
        TEST_RUN_CASE(caseAdmissionDeadline);
        TEST_RUN_CASE(caseRecoveredBurst);
        TEST_RUN_CASE(caseCarrierResumeDuringEmit);
        TEST_RUN_CASE(caseSendThreshold);
        TEST_RUN_CASE(caseStartupPressure);
        TEST_RUN_CASE(casePressureDuringPayload);
        TEST_RUN_CASE(caseWorkerStopDuringHandshake);
        TEST_RUN_CASE(caseIgnoredInputKeepsServiceDeadline);
        TEST_RUN_CASE(caseConstructorErrors);
        TEST_RUN_CASE(caseWorkerQuiescesBeforePortClosure);
        enetRequire(twfComponentTimers(getWorkerLoop(0)) == 0, "a timer survived worker drain");
        enetRuntimeStop();
    }
    return 0;
}
