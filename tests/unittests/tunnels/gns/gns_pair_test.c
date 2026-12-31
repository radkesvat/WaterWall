/* CTest: waterwall.gns_pair_unit.
 * The real GnsClient and GnsServer tunnels in one chain between three fixture tunnels:
 *
 *     source -> GnsClient -> wire -> GnsServer -> service
 *
 * The fixture owns the application line and the UDP-facing carrier line, as a TCP listener and a UDP listener
 * would. GnsClient owns its transport line and GnsServer owns its service line. GameNetworkingSockets runs its own
 * service thread and reads its own clock, so the test runs in real time and waits with deadlines. Covers line
 * ownership and context, transfer, Est mapping, every Finish path,
 * Pause/Resume composition, the admission deadline, worker shutdown with and without a finished handshake, and
 * constructor errors. Every case starts and stops the library, and the whole list runs on two runtimes in one
 * process. */

#include "GnsClient/interface.h"
#include "GnsCommon/engine.h"
#include "GnsServer/interface.h"

#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/session_reader.h"
#include "gns_runtime.h"
#include "net/tunnel_progress.h"

#include <stdio.h>

#if defined(GNS_PAIR_TEST_WRAP)
#include "fixtures/controlled_clock.h"
#endif

enum
{
    kMaxPackets   = 8192,
    kChunk        = 16384,
    kWaitMs       = kGnsTestDeadlineMs,
    kCloseWaitMs  = 5000,
    kWirePeerPort = 23456,
};

typedef enum carrier_flow_on_service_init_e
{
    kNoCarrierFlowOnServiceInit,
    kCarrierPauseOnServiceInit,
    kCarrierResumeOnServiceInit,
} carrier_flow_on_service_init_t;

typedef enum carrier_finish_trigger_e
{
    kNoCarrierFinishTrigger,
    kFinishCarrierWithOpenConsumer,
    kFinishCarrierOnDelivery,
} carrier_finish_trigger_t;

typedef struct packet_s
{
    sbuf_t  *buffer;
    unsigned direction; /* 0 = client to server, 1 = server to client */
} packet_t;

typedef struct fixture_s
{
    twf_payload_gate_t   write_gate;
    twf_session_reader_t source_reader, service_reader, transport_reader, carrier_reader;
    void (*on_ready)(tunnel_t *, line_t *);
    node_t          nodes[5];
    tunnel_t       *source, *client, *wire, *server, *service;
    tunnel_chain_t *chain;
    line_t         *app;          /* created and owned by the fixture */
    line_t         *transport;    /* created by GnsClient; the fixture holds a reference only */
    line_t         *carrier;      /* created and owned by the fixture */
    line_t         *service_line; /* created by GnsServer; the fixture holds a reference only */
    packet_t        queue[kMaxPackets];
    size_t          count_packets;
    size_t          sent[2], received[2]; /* 0 = toward the service, 1 = toward the application */
    size_t          received_at_finish[2];
    unsigned        app_finishes, app_ests, app_pauses, app_resumes;
    unsigned        service_inits, service_finishes, service_pauses, service_resumes;
    unsigned        transport_finishes, carrier_finishes, carrier_ests;
    unsigned        wire_pauses[2], wire_resumes[2]; /* 0 = on the transport, 1 = on the carrier */
    bool            hold_wire;                       /* datagrams wait in the queue */
    bool            drop_wire;                       /* datagrams are lost */

    carrier_finish_trigger_t carrier_finish_trigger;
    unsigned                 receive_direction;
    bool                     abort_receiving_carrier;

    bool                           service_est_on_pause;
    carrier_flow_on_service_init_t carrier_flow_on_service_init;
    bool                           pause_carrier_before_service;
    bool                           wire_read_paused[2];
    bool                           application_finished[2];
    bool                           finish_service_in_init;
    bool                           defer_client_est;
} fixture_t;

static fixture_t *active;

static void firstWriteDuringRelease(void);
static void finishReceivingCarrier(line_t *line);

static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    if (! twfLinkedTurn(owner, line))
    {
        if (owner == active->source && tunnelNotified(owner, line, true, kNotifyTurn))
            firstWriteDuringRelease();
        if (owner == active->wire && tunnelNotified(owner, line, line == active->carrier, kNotifyTurn))
        {
            finishReceivingCarrier(line);
            return;
        }
    }
    if (owner == active->source)
        twfCheckReader(&active->source_reader, owner, line);
    else if (owner == active->service)
        twfCheckReader(&active->service_reader, owner, line);
    else
        twfCheckReader(line == active->carrier ? &active->carrier_reader : &active->transport_reader, owner, line);
}

static unsigned   timers_at_start;

static const char kWirePeerAddress[] = "127.0.0.3";

static void pauseApplicationReads(unsigned direction);

static void requireApplicationOpen(unsigned direction)
{
    gnsRequire(! active->application_finished[direction], "a callback reached an application after its Finish");
}

static bool isIcmpOnly(const address_context_t *address)
{
    return address->proto_icmp && ! address->proto_tcp && ! address->proto_udp && ! address->proto_packet;
}

static uint8_t patternByte(size_t offset)
{
    return (uint8_t) (offset * 29U + 17U);
}

static void finishReceivingCarrier(line_t *userdata)
{
    if (active->abort_receiving_carrier)
        tunnelFailLine(active->wire, userdata);
    else
        tunnelCloseFrom(active->wire, userdata);
}

static void checkPayload(unsigned direction, line_t *line, sbuf_t *payload)
{
    const uint8_t *bytes = sbufGetRawPtr(payload);
    for (size_t i = 0; i < sbufGetLength(payload); ++i)
    {
        gnsRequire(bytes[i] == patternByte(active->received[direction] + i), "the stream changed or was reordered");
    }
    active->received[direction] += sbufGetLength(payload);
    lineReuseBuffer(line, payload);
    if (active->carrier_finish_trigger != kNoCarrierFinishTrigger && direction == active->receive_direction)
    {
        gnsRequire(active->received[direction] < active->sent[direction], "the first delivery exhausted the batch");
        if (active->carrier_finish_trigger == kFinishCarrierOnDelivery)
            twfParkPayload(&active->write_gate, direction ? active->source : active->service, line, ! direction);
        active->carrier_finish_trigger = kNoCarrierFinishTrigger;
        line_t *carrier                = direction ? active->transport : active->carrier;
        gnsRequire(tunnelRequestTurn(active->wire, carrier, ! direction, false),
                   "could not schedule receiving wire loss");
    }
}

/* Fixture source: the owner of the application line. */

static void appFinish(tunnel_t *t, line_t *line)
{
    requireApplicationOpen(0);
    gnsRequire(t == active->source && line == active->app, "Finish reached a foreign application line");
    gnsRequire(! lineHasPeerWriteShutdown(line), "ordinary application Finish marked a peer write shutdown");
    active->application_finished[0] = true;
    active->received_at_finish[1]   = active->received[1];
    active->app_finishes += 1;
}

static void appEst(tunnel_t *t, line_t *line)
{
    requireApplicationOpen(0);
    gnsRequire(t == active->source && line == active->app, "Est reached a foreign application line");
    active->app_ests += 1;
}

static input_result_t appPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *payload = inputTake(input);
    requireApplicationOpen(0);
    gnsRequire(t == active->source && line == active->app, "payload reached a foreign application line");
    checkPayload(1, line, payload);
    return kInputReady;
}

static void appReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        requireApplicationOpen(0);
        discard t;
        discard line;
        active->app_pauses += 1;
        return;
    }

    requireApplicationOpen(0);
    // A pressure withdrawal from a sealed edge cannot resume production.
    if (tunnelCanSend(t, line, true))
        active->app_resumes += 1;
    if (active->on_ready)
        active->on_ready(t, line);
}

/* Fixture wire: stands where UdpConnector and UdpListener would be. */

static void queuePacket(unsigned direction, sbuf_t *packet)
{
    if (active->drop_wire)
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), packet);
        return;
    }
    gnsRequire(sbufGetLength(packet) + 28U <= 1500U, "a datagram exceeds the configured send MTU");
    gnsRequire(active->count_packets < kMaxPackets, "the fixture wire overflowed");
    active->queue[active->count_packets++] = (packet_t) {.buffer = packet, .direction = direction};
}

static void deliverPacket(packet_t packet)
{
    if (packet.direction == 0 && ! active->wire_read_paused[1] && active->carrier != NULL &&
        lineIsAlive(active->carrier))
    {
        tunnelNextUpstreamPayload(active->wire, active->carrier, packet.buffer);
    }
    else if (packet.direction == 1 && ! active->wire_read_paused[0] && active->transport != NULL &&
             lineIsAlive(active->transport))
    {
        tunnelPrevDownstreamPayload(active->wire, active->transport, packet.buffer);
    }
    else
    {
        bufferpoolReuseBuffer(getWorkerBufferPool(0), packet.buffer);
    }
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
            deliverPacket(batch[i]);
        }
        memoryFree(batch);
    }
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped);

static void wireInit(tunnel_t *t, line_t *line)
{
    gnsRequire(t == active->wire && active->transport == NULL && line != active->app,
               "the client did not split its borrowed application and its owned carrier");
    gnsRequire(lineGetWID(line) == lineGetWID(active->app), "the client's carrier moved workers");
    address_context_t       *destination     = lineGetDestinationAddressContext(line);
    const address_context_t *app_destination = lineGetDestinationAddressContext(active->app);
    gnsRequire(addresscontextClassifyTransport(lineGetSourceAddressContext(line)) == kAddressContextTransportUdp &&
                   addresscontextClassifyTransport(destination) == kAddressContextTransportUdp,
               "the client's carrier is not marked as UDP in both contexts");
    gnsRequire(isIcmpOnly(lineGetSourceAddressContext(active->app)) &&
                   addresscontextClassifyTransport(app_destination) == kAddressContextTransportTcp,
               "the client changed the borrowed application's transport metadata");
    gnsRequire(addresscontextDestinationIsPinned(app_destination) && addresscontextIsResolverDns(app_destination) &&
                   app_destination->port == 12345 && destination->port == 12345 &&
                   lineGetSourceAddressContext(line)->port == 45678,
               "the client lost the application endpoints or changed its original destination flags");
    gnsRequire(! addresscontextIsResolverDns(destination), "the outer carrier inherited the DNS origin flag");
    /* The fixture stands in for UdpConnector, which uses the configured peer whenever there is no pin. */
    if (! addresscontextDestinationIsPinned(destination))
    {
        gnsRequire(addresscontextSetIpAddressPortProtocol(destination, kWirePeerAddress, kWirePeerPort, IP_PROTO_UDP),
                   "configured peer address setup failed");
    }
    gnsRequire(destination->port == kWirePeerPort && ! addresscontextDestinationIsPinned(destination),
               "the client sent to the application's pinned destination instead of the configured peer");
    gnsRequire(line->routing_context.local_listener_port == 34567 && line->routing_context.peer_source_port == 45678,
               "the client's carrier lost the routing context");
    gnsRequire(lineHasAuthenticatedCredentials(line, "pair-user", "pair-password"),
               "the client's carrier lost the routing identity");
    active->transport = line;
    twfOpenReader(&active->transport_reader, t, line, false, wireReads);
    lineRef(line);
    /* The UDP side: one incoming carrier line, owned here, opened toward the server. */
    active->carrier = twfObservedLine(t);
    lineCopyContext(active->carrier, line);
    addresscontextClearProtocols(lineGetSourceAddressContext(active->carrier));
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(active->carrier), IP_PROTO_UDP);
    tunnelNextUpstreamInit(t, active->carrier);
    gnsRequire(! lineTunnelIsAttached(active->carrier, active->server) && lineRunnableEventCount(active->carrier) == 1,
               "companion Init ran inside the wire callback");
    twfOpenReader(&active->carrier_reader, t, active->carrier, true, wireReads);
    gnsRequire(active->service_inits == 0, "the server created a service line before the native handshake");
    gnsRequire(addresscontextClassifyTransport(lineGetSourceAddressContext(active->carrier)) ==
                       kAddressContextTransportNone &&
                   addresscontextClassifyTransport(lineGetDestinationAddressContext(active->carrier)) ==
                       kAddressContextTransportUdp,
               "the server changed the borrowed carrier's transport metadata");
    if (lineIsAlive(active->carrier) && active->pause_carrier_before_service)
    {
        tunnelHoldPressure(t, active->carrier, false);
    }
    if (lineIsAlive(line) && ! active->defer_client_est)
    {
        tunnelPrevDownstreamEst(t, line);
    }
}

static void finishCarrier(tunnel_t *t, line_t *line, unsigned direction)
{
    gnsRequire(t == active->wire && line == (direction ? active->carrier : active->transport),
               "closing the wrong wire leg");
    finishReceivingCarrier(line);
    gnsRequire(! lineCanStartWork(line, t), "wire still accepts work after carrier loss");
}

static input_result_t wireUp(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    gnsRequire(t == active->wire && line == active->transport, "the client sent on a foreign line");
    queuePacket(0, packet);
    return kInputReady;
}

static input_result_t wireDown(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    gnsRequire(t == active->wire && line == active->carrier, "the server sent on a foreign line");
    queuePacket(1, packet);
    return kInputReady;
}

static void transportFinish(tunnel_t *t, line_t *line)
{
    gnsRequire(t == active->wire && line == active->transport, "Finish reached a foreign transport");
    active->transport_finishes += 1;
}

static void carrierFinish(tunnel_t *t, line_t *line)
{
    gnsRequire(t == active->wire && line == active->carrier, "Finish reached a foreign carrier");
    active->carrier_finishes += 1;
}

static void carrierEst(tunnel_t *t, line_t *line)
{
    gnsRequire(t == active->wire && line == active->carrier, "Est reached a foreign carrier");
    active->carrier_ests += 1;
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped)
{
    gnsRequire(t == active->wire, "wire pressure reached a foreign node");
    const unsigned direction            = line == active->carrier ? 1 : 0;
    active->wire_read_paused[direction] = stopped;
    if (stopped)
        active->wire_pauses[direction] += 1;
    else
        active->wire_resumes[direction] += 1;
}

/* Fixture service: stands where TcpConnector would be. */

static void finishApplication(unsigned direction);

static void serviceReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        requireApplicationOpen(1);
        gnsRequire(t == active->service && line == active->service_line, "Pause reached a foreign service line");
        active->service_pauses += 1;
        if (active->service_est_on_pause)
            tunnelPrevDownstreamEst(t, line);
        return;
    }

    requireApplicationOpen(1);
    gnsRequire(t == active->service && line == active->service_line, "Resume reached a foreign service line");
    gnsRequire(active->service_pauses > active->service_resumes, "Resume overtook the service's Pause");
    active->service_resumes += 1;
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    gnsRequire(t == active->service && line != active->carrier && active->service_line == NULL,
               "the server reused the borrowed carrier as its service line");
    gnsRequire(lineGetWID(line) == lineGetWID(active->carrier), "the service line moved workers");
    const address_context_t *destination = lineGetDestinationAddressContext(line);
    gnsRequire(addresscontextClassifyTransport(lineGetSourceAddressContext(line)) == kAddressContextTransportTcp &&
                   addresscontextClassifyTransport(destination) == kAddressContextTransportTcp,
               "the service line is not marked as TCP in both contexts");
    gnsRequire(destination->port == kWirePeerPort && lineGetSourceAddressContext(line)->port == 45678,
               "the service line lost its carrier's endpoints");
    gnsRequire(line->routing_context.local_listener_port == 34567 && line->routing_context.peer_source_port == 45678,
               "the service line lost the routing context");
    gnsRequire(lineHasAuthenticatedCredentials(line, "pair-user", "pair-password"),
               "the service line lost the routing identity");
    active->service_line = line;
    twfOpenReader(&active->service_reader, t, line, false, serviceReads);
    lineRef(line);
    active->service_inits += 1;
    if (active->finish_service_in_init)
    {
        finishApplication(1);
        return;
    }
    if (! active->service_est_on_pause)
        tunnelPrevDownstreamEst(t, line);
    if (active->carrier_flow_on_service_init == kCarrierPauseOnServiceInit)
    {
        tunnelHoldPressure(active->wire, active->carrier, false);
        gnsRequire(active->service_pauses == 0, "carrier Pause interrupted service Init");
    }
    else if (active->carrier_flow_on_service_init == kCarrierResumeOnServiceInit)
    {
        tunnelReleaseDownstreamInput(active->wire, active->carrier);
        gnsRequire(active->service_resumes == 0, "carrier Resume interrupted service Init");
    }
}

static input_result_t servicePayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *payload = inputTake(input);
    requireApplicationOpen(1);
    gnsRequire(t == active->service && line == active->service_line, "payload reached a foreign service line");
    checkPayload(0, line, payload);
    return kInputReady;
}

static void serviceFinish(tunnel_t *t, line_t *line)
{
    requireApplicationOpen(1);
    gnsRequire(t == active->service && line == active->service_line, "Finish reached a foreign service line");
    gnsRequire(! lineHasPeerWriteShutdown(line), "ordinary service Finish marked a peer write shutdown");
    active->application_finished[1] = true;
    active->received_at_finish[0]   = active->received[0];
    active->service_finishes += 1;
}

/* The test runs in real time, so no timeout is short: a short one could end a session on a slow host before the
 * case reaches the step it is about. The liveness timeout never comes: a close notice that does not arrive must
 * fail the case at its deadline, not pass as a peer that timed out. */
static const char kDefaultSettings[] =
    "{\"send-rate\":20000000,\"send-buffer-limit\":65536,\"no-recv-timeout-ms\":600000}";
static const char kSmallReceiver[] =
    "{\"send-rate\":20000000,\"send-buffer-limit\":65536,\"receive-buffer-limit\":131072,"
    "\"no-recv-timeout-ms\":600000}";
static const char kShortHandshake[] = "{\"send-rate\":20000000,\"timeout-initial-ms\":600}";

static void setup(fixture_t *fixture, const char *settings)
{
    memoryZero(fixture, sizeof(*fixture));
    active            = fixture;
    fixture->nodes[0] = (node_t) {.type = stringDuplicate("FixtureSource"), .flags = kNodeFlagChainHead};
    fixture->nodes[1] = nodeGnsClientGet();
    fixture->nodes[2] = (node_t) {.type = stringDuplicate("FixtureWire")};
    fixture->nodes[3] = nodeGnsServerGet();
    fixture->nodes[4] = (node_t) {.type = stringDuplicate("FixtureService"), .flags = kNodeFlagChainEnd};
    fixture->nodes[1].node_settings_json = cJSON_Parse(settings);
    fixture->nodes[3].node_settings_json = cJSON_Parse(settings);
    fixture->source                      = tunnelCreate(&fixture->nodes[0], 0, 0);
    fixture->client                      = fixture->nodes[1].createHandle(&fixture->nodes[1]);
    fixture->wire                        = tunnelCreate(&fixture->nodes[2], 0, 0);
    fixture->server                      = fixture->nodes[3].createHandle(&fixture->nodes[3]);
    fixture->service                     = tunnelCreate(&fixture->nodes[4], 0, 0);
    gnsRequire(fixture->source && fixture->client && fixture->wire && fixture->server && fixture->service,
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
    gnsRequire(addresscontextSetIpAddressPortProtocol(
                   lineGetSourceAddressContext(active->app), "127.0.0.2", 45678, IP_PROTO_ICMP),
               "fixture source address setup failed");
    address_context_t *destination = lineGetDestinationAddressContext(active->app);
    addresscontextDomainSetByString(destination, "pair.fixture");
    addresscontextSetPort(destination, 12345);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    addresscontextSetDestinationPinned(destination, true);
    addresscontextSetResolverDns(destination, true);
    lineAddAuthenticatedCredentials(active->app, "pair-user", "pair-password");
    active->app->routing_context.local_listener_port = 34567;
    active->app->routing_context.peer_source_port    = 45678;
    tunnelNextUpstreamInit(active->source, active->app);
    if (lineCanStartWork(active->app, active->source))
        twfOpenReader(&active->source_reader, active->source, active->app, true, appReads);
    flushWire();
}

/* Runs what is due on the worker, which includes the wakes of the library's own thread, and moves the wire. */
static void step(void)
{
    gnsTestStep();
    flushWire();
}

static bool pumpUntilWithin(bool (*done)(void), unsigned timeout_ms)
{
    const uint64_t deadline = gnsTestNowMs() + timeout_ms;
    step();
    while (! done() && gnsTestNowMs() < deadline)
    {
        wwSleepMS(1);
        step();
    }
    return done();
}

static bool pumpUntil(bool (*done)(void))
{
    return pumpUntilWithin(done, kWaitMs);
}

/* Lets real time pass while the worker and the wire keep moving. */
static void pumpFor(unsigned milliseconds)
{
    const uint64_t end = gnsTestNowMs() + milliseconds;
    while (gnsTestNowMs() < end)
    {
        step();
        wwSleepMS(1);
    }
}

/* The worker loop's clock, which is the one the sessions read. */
static uint64_t loopNowMs(void)
{
    wloopUpdateTime(getWorkerLoop(0));
    return wloopNowMonotonicMS(getWorkerLoop(0));
}

static void sendBytes(unsigned direction, size_t size)
{
    line_t *line = direction ? active->service_line : active->app;
    gnsRequire(line != NULL && lineIsAlive(line), "sending on a retired line");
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

static void pauseApplicationReads(unsigned direction)
{
    if (direction)
    {
        tunnelHoldPressure(active->service, active->service_line, true);
    }
    else
    {
        tunnelHoldPressure(active->source, active->app, false);
    }
    gnsRequire(! active->wire_read_paused[direction] && ! active->wire_pauses[direction],
               "application pressure blocked UDP ingress");
}

static void finishApplication(unsigned direction)
{
    active->application_finished[direction] = true;
    if (direction)
    {
        tunnelCloseFrom(active->service, active->service_line);
        gnsRequire(! lineCanStartWork(active->service_line, active->service),
                   "service still accepts new work after close");
    }
    else
    {
        tunnelCloseFrom(active->source, active->app);
        gnsRequire(! lineCanStartWork(active->app, active->source), "owner still accepts new work after close");
    }
}

static bool appReady(void)
{
    return active->app_pauses == active->app_resumes;
}

static bool serviceReady(void)
{
    return active->service_pauses == active->service_resumes;
}

/* Sends as a producer does: it waits while its line is paused. GNS itself has no flow control. */
static void sendChunks(unsigned direction, int count)
{
    for (int i = 0; i < count; ++i)
    {
        gnsRequire(pumpUntil(direction ? serviceReady : appReady), "a paused producer was never resumed");
        sendBytes(direction, kChunk);
    }
}

static void requireRetired(line_t *line, tunnel_t *tunnel, const char *message)
{
    if (line == NULL)
    {
        return;
    }
    gnsRequire(! lineIsAlive(line), message);
    gnsRequire(! lineTunnelIsAttached(line, tunnel), "participant survived close");
    twfReleaseObservedLine(line);
}

static void teardown(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    active->client->onQuiesceRequest(active->client, context);
    active->server->onQuiesceRequest(active->server, context);
    active->client->onWorkerQuiesce(active->client, 0, context);
    active->server->onWorkerQuiesce(active->server, 0, context);
    active->client->onQuiesceWait(active->client, context);
    active->server->onQuiesceWait(active->server, context);
    if (active->app != NULL && lineIsAlive(active->app))
    {
        tunnelCloseFrom(active->source, active->app);
        gnsRequire(! lineCanStartWork(active->app, active->source), "owner still accepts new work after close");
    }
    if (active->carrier != NULL && lineIsAlive(active->carrier))
    {
        tunnelCloseFrom(active->wire, active->carrier);
        gnsRequire(! lineIsAlive(active->carrier), "owner close did not retire both participants");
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
    /* Destroying the last GNS tunnel stops the library and its thread. */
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
    /* Wakes that were on their way to the sessions find them gone. */
    gnsTestStep();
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

static bool appPaused(void)
{
    return active->app_pauses == 2;
}

static bool wireHasPacket(void)
{
    return active->count_packets >= 1;
}

static bool serverAnswered(void)
{
    for (size_t i = 0; i < active->count_packets; ++i)
    {
        if (active->queue[i].direction == 1)
        {
            return true;
        }
    }
    return false;
}

static bool appResumed(void)
{
    return active->app_resumes == 2;
}

static void openPair(fixture_t *fixture, const char *settings)
{
    setup(fixture, settings);
    openApp();
    gnsRequire(active->transport != NULL && active->carrier != NULL, "the client did not open its carrier");
    gnsRequire(pumpUntil(serviceOpened), "the native handshake did not open a service line");
}

static void caseTransferAndOwnership(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    tunnelPrevDownstreamEst(fixture.wire, fixture.transport);
    tunnelPrevDownstreamEst(fixture.service, fixture.service_line);
    gnsRequire(fixture.app_ests == 1, "the carrier's Est was not relayed to the application once");
    gnsRequire(fixture.carrier_ests == 1, "the service line's Est was not relayed to the carrier");
    sendChunks(0, 12);
    sendChunks(1, 6);
    gnsRequire(pumpUntil(transferDone), "the transfer did not finish");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[0], 12 * (size_t) kChunk, "the service received less");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[1], 6 * (size_t) kChunk, "the application received less");
    gnsRequire(fixture.app_finishes == 0 && fixture.service_finishes == 0, "a line was finished during transfer");
    teardown();
}

static void wireInitPaused(tunnel_t *t, line_t *line)
{
    wireInit(t, line);
    tunnelHoldPressure(t, line, true);
}

static void wireInitResumed(tunnel_t *t, line_t *line)
{
    wireInitPaused(t, line);
    tunnelReleaseUpstreamInput(t, line);
    gnsRequire(! wireHasPacket(), "Resume started the handshake before carrier Init returned");
}

static void appResumeAndPauseCarrier(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    tunnelHoldPressure(active->wire, active->transport, true);
}

static void firstWriteDuringRelease(void)
{
    gnsRequire(! appReady() && ! wireHasPacket(), "first write missed the pending producer release");
    sendBytes(0, 37);
}

static void caseStartupWriteDuringRelease(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.wire->fnInitU = wireInitPaused;
    fixture.hold_wire     = true;
    openApp();
    step(); // The startup wake must now wait on the held carrier.

    /* A read already in flight arrives after the carrier becomes writable
     * but before its linked producer release. The write takes a new hold. */
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(tunnelRequestTurn(fixture.source, fixture.app, true, false), "failed to queue the admitted first write");
    wloopLeaveOperation(getWorkerLoop(0));
    gnsRequire(fixture.sent[0] == 37 && ! appReady(), "first write did not retain the independent startup hold");
    gnsRequire(pumpUntilWithin(wireHasPacket, kCloseWaitMs), "first write canceled the only client startup wake");
    fixture.hold_wire = false;
    gnsRequire(pumpUntil(transferDone) && pumpUntil(appReady) && fixture.app_resumes == 1,
               "client startup lost the admitted write or its producer release");
    teardown();
}

static void caseClientStartupPressure(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    /* The first producer turn can run before the owner wake starts GNS.
     * Hold a cooperative producer after admitting its complete first write.
     * A carrier Resume cannot release the independent startup hold. */
    openApp();
    sendBytes(0, kChunk);
    gnsRequire(fixture.app_pauses == 1 && fixture.app_resumes == 0 && ! wireHasPacket(),
               "a producer can fill the retained-input queue before native startup");
    tunnelHoldPressure(fixture.wire, fixture.transport, true);
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(fixture.app_pauses == 1 && fixture.app_resumes == 0, "carrier Resume released pending startup input");
    gnsRequire(pumpUntil(appReady) && pumpUntil(transferDone) && fixture.app_resumes == 1,
               "startup did not release its producer once or lost its first write");
    teardown();

    setup(&fixture, kDefaultSettings);
    fixture.wire->fnInitU    = wireInitResumed;
    fixture.defer_client_est = true;
    openApp();
    gnsRequire(appReady() && pumpUntil(serviceOpened) && fixture.app_ests == 0,
               "a Resume inside carrier Init did not let the client start without Est");
    teardown();

    setup(&fixture, kDefaultSettings);
    fixture.wire->fnInitU     = wireInitPaused;
    fixture.on_ready          = appResumeAndPauseCarrier;
    fixture.defer_client_est  = true;
    openApp();
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(! wireHasPacket() && fixture.app_pauses == 2, "startup ignored a nested carrier Pause");
    fixture.on_ready = NULL;
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(appReady() && pumpUntil(serviceOpened) && fixture.app_ests == 0,
               "the next Resume did not start a writable carrier");
    teardown();

    setup(&fixture, kDefaultSettings);
    fixture.wire->fnInitU    = wireInitPaused;
    fixture.defer_client_est = true;
    fixture.hold_wire        = true;
    openApp();
    gnsRequire(fixture.app_pauses == 1 && fixture.app_resumes == 0, "carrier Init failed to pause the producer");
    /* A batch already in flight can arrive after Pause. Its owner finishes before the carrier is ready. */
    sendBytes(0, 37);
    gnsRequire(lineInputCost(fixture.app, true).charge == 0,
               "pre-start write remained charged to the application after session admission");
    sendBytes(0, kChunk);
    gnsRequire(lineQueuedCost(fixture.app, true).bytes == kChunk &&
                   lineInputCost(fixture.app, true).charge == lineQueuedCost(fixture.app, true).charge,
               "the second pre-start write did not wait at the WW gate");
    finishApplication(0);
    gnsRequire(! wireHasPacket() && lineIsAlive(fixture.transport), "the paused carrier started or lost its drain");
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    fixture.hold_wire = false;
    gnsRequire(pumpUntilWithin(allFinished, kCloseWaitMs) && transferDone() && fixture.service_inits == 1,
               "Resume did not drain all pre-start writes through one handshake");
    gnsRequire(fixture.app_finishes == 0 && fixture.app_resumes == 0, "startup reached the detached application");
    teardown();
}

#if defined(GNS_PAIR_TEST_WRAP)
static void caseStartupWakeExpiry(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    openApp();
    // The first write holds further input until the deferred client start.
    sendBytes(0, 37);
    sendBytes(0, 1);
    const uint32_t previous      = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = 25;
    finishApplication(0);
    GSTATE.line_close_timeout_ms = previous;
    gnsRequire(tunnelReceiverPayloadPending(fixture.client, fixture.app, true) && ! wireHasPacket(),
               "expected a delayed handshake with Finish behind the last write");
    // Only the owner clock advances. The native library retains its own clock.
    twfSetTimeMS(twfCloseDeadlineMS(fixture.app));
    gnsTestStep();
    twfSetTimeMS(0);
    gnsRequire(! lineIsAlive(fixture.app) && fixture.app->aborting && ! lineIsAlive(fixture.transport) &&
                   ! wireHasPacket(),
               "GNS startup wake continued an expired application");
    teardown();
}
#endif

static void appResumeAndFinishCarrier(tunnel_t *t, line_t *line)
{
    tunnelHoldPressure(t, line, false);
    gnsRequire(tunnelRequestTurn(active->wire, active->transport, false, false), "carrier close turn refused");
}

static bool transportFinished(void)
{
    return ! lineIsAlive(active->transport);
}

static void caseClientStartupInterrupted(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.wire->fnInitU     = wireInitPaused;
    fixture.on_ready          = appResumeAndFinishCarrier;
    openApp();
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(! lineIsAlive(fixture.transport) && fixture.app_finishes == 1 && fixture.transport_finishes == 0,
               "carrier Finish inside startup Resume did not retire the client");
    gnsRequire(! wireHasPacket(), "the interrupted client emitted a handshake");
    teardown();

    setup(&fixture, kShortHandshake);
    fixture.wire->fnInitU = wireInitPaused;
    fixture.hold_wire     = true;
    const uint64_t begin  = loopNowMs();
    openApp();
    gnsRequire(pumpUntilWithin(appFinished, kCloseWaitMs) && loopNowMs() >= begin + 600,
               "a paused client did not respect timeout-initial-ms");
    gnsRequire(! wireHasPacket() && fixture.transport_finishes == 1 && ! lineIsAlive(fixture.transport),
               "the paused client emitted a handshake or leaked its carrier");
    teardown();

    /* An application Finish while paused can impose an even earlier deadline. */
    setup(&fixture, "{\"timeout-initial-ms\":10000,\"close-drain-timeout-ms\":100}");
    fixture.wire->fnInitU = wireInitPaused;
    fixture.hold_wire     = true;
    openApp();
    sendBytes(0, 37);
    const uint64_t closing = gnsTestNowMs();
    finishApplication(0);
    gnsRequire(pumpUntilWithin(transportFinished, kCloseWaitMs) && gnsTestNowMs() >= closing + 100,
               "a paused drain did not respect close-drain-timeout-ms");
    gnsRequire(! wireHasPacket() && fixture.transport_finishes == 1, "an expired drain started the handshake");
    teardown();
}

static void caseServiceEstDuringPromotion(void)
{
    static fixture_t          fixture;
    for (unsigned paused = 0; paused < 2; ++paused)
    {
        setup(&fixture, kDefaultSettings);
        fixture.pause_carrier_before_service = paused != 0;
        fixture.service_est_on_pause         = paused != 0;
        fixture.defer_client_est             = true;
        openApp();
        /* The application's Init returned alive. A first write does not need the carrier's Est. */
        sendBytes(0, kChunk);
        gnsRequire(pumpUntil(serviceOpened), "the service did not open");
        gnsRequire(fixture.carrier_ests == 1, "the service did not establish its carrier");
        tunnelPrevDownstreamEst(fixture.service, fixture.service_line);
        gnsRequire(fixture.carrier_ests == 1, "repeated readiness reached the same carrier twice");
        gnsRequire(pumpUntil(transferDone) && fixture.app_ests == 0,
                   "startup traffic waited for a carrier Est after Init");
        teardown();
    }
}

static void caseServicePauseDuringPromotion(void)
{
    static fixture_t fixture;
    const struct
    {
        bool                           pause_before_service;
        carrier_flow_on_service_init_t flow_on_init;
        bool                           held;
    } cases[] = {
        {false, kCarrierPauseOnServiceInit, true},
        {true, kNoCarrierFlowOnServiceInit, true},
        {true, kCarrierResumeOnServiceInit, false},
        {true, kCarrierPauseOnServiceInit, true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        setup(&fixture, kDefaultSettings);
        fixture.pause_carrier_before_service = cases[i].pause_before_service;
        fixture.carrier_flow_on_service_init = cases[i].flow_on_init;
        openApp();
        gnsRequire(pumpUntil(serviceOpened), "the service did not open");
        gnsRequire(tunnelConsumerPaused(fixture.service, fixture.service_line, false) == cases[i].held,
                   "service promotion used stale carrier state");
        teardown();
    }
}

static void caseServiceFinishDuringPromotion(void)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.pause_carrier_before_service = true;
    fixture.finish_service_in_init       = true;
    openApp();
    gnsRequire(pumpUntil(serviceOpened), "the service did not open");
    gnsRequire(fixture.carrier_ests == 0 && ! lineIsAlive(fixture.service_line),
               "service refusal published readiness or retained the service");
    gnsRequire(fixture.service_pauses == 0 && fixture.service_resumes == 0,
               "promotion delivered pending pressure after reentrant service Finish");
    gnsRequire(pumpUntilWithin(allFinished, kCloseWaitMs), "reentrant service Finish did not close the carriers");
    teardown();
}

static void caseApplicationFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    pauseApplicationReads(0);
    fixture.hold_wire = true;
    sendBytes(0, 4U * kChunk);
    fixture.hold_wire = false;
    /* The application detaches. Its carrier retains already accepted bytes until acknowledged. */
    finishApplication(0);
    gnsRequire(! fixture.wire_pauses[0] && ! fixture.wire_resumes[0],
               "application Finish toggled the client's carrier reads");
    gnsRequire(pumpUntilWithin(allFinished, kCloseWaitMs), "the client close did not complete within its drain budget");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[0], 4 * (size_t) kChunk, "bytes sent before Finish were lost");
    gnsRequire(fixture.app_finishes == 0, "Finish was reflected to the application's owner");
    gnsRequire(fixture.service_finishes == 1, "the service did not hear the close exactly once");
    gnsRequire(fixture.carrier_finishes == 1, "the server did not finish its carrier toward the owner");
    gnsRequire(fixture.transport_finishes == 1, "the client did not finish its carrier toward the next node");
    teardown();
}

static void caseServiceFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    pauseApplicationReads(1);
    fixture.hold_wire = true;
    sendBytes(1, 4U * kChunk);
    fixture.hold_wire = false;
    finishApplication(1);
    gnsRequire(! fixture.wire_pauses[1] && ! fixture.wire_resumes[1],
               "service Finish toggled the server's carrier reads");
    gnsRequire(pumpUntilWithin(allFinished, kCloseWaitMs), "the server close did not complete within its drain budget");
    gnsRequire(appFinished(), "the application was not finished after the peer closed");
    TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received[1], 4 * (size_t) kChunk, "bytes sent before Finish were lost");
    gnsRequire(fixture.service_finishes == 0, "Finish was reflected to the service's neighbour");
    gnsRequire(fixture.carrier_finishes == 1 && fixture.transport_finishes == 1, "a carrier was not finished once");
    teardown();
}

static void caseCarrierFinishDuringClose(void)
{
    static fixture_t fixture;
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        openPair(&fixture, kDefaultSettings);
        pauseApplicationReads(direction);
        fixture.hold_wire = true;
        sendBytes(direction, kChunk);
        line_t *carrier = direction ? fixture.carrier : fixture.transport;
        wloopEnterOperation();
        finishApplication(direction);
        gnsRequire(tunnelRequestTurn(fixture.wire, carrier, direction, false), "carrier close turn refused");
        wloopLeaveOperation(getWorkerLoop(0));
        gnsRequire(! fixture.wire_pauses[direction] && ! lineIsAlive(carrier),
                   "carrier Finish during the send drain did not retire the carrier");
        gnsRequire((direction ? fixture.carrier_finishes : fixture.transport_finishes) == 0,
                   "Finish was reflected toward the carrier that stopped during close");
        teardown();
    }
}

static void caseCarrierFinish(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    /* The UDP owner finishes the borrowed carrier: the server aborts at once and reflects nothing. */
    tunnelCloseFrom(fixture.wire, fixture.carrier);
    gnsRequire(! lineIsAlive(fixture.carrier), "owner close did not retire both participants");
    gnsRequire(fixture.service_finishes == 1 && ! lineIsAlive(fixture.service_line),
               "the service line was not finished and destroyed with its carrier");
    gnsRequire(fixture.carrier_finishes == 0, "Finish was reflected to the carrier's owner");

    /* The other wire slot now closes the independent client transport. */
    tunnelCloseFrom(fixture.wire, fixture.transport);
    gnsRequire(! lineIsAlive(fixture.transport), "the client kept its owned carrier alive after Finish");
    gnsRequire(fixture.app_finishes == 1, "the application was not finished with its carrier");
    gnsRequire(fixture.transport_finishes == 0, "Finish was reflected to the carrier's neighbour");
    teardown();
}

static packet_t takeDataPacket(unsigned direction, size_t message_size)
{
    /* Each test message fits in one packet. The size bands exclude the small priming traffic
     * and prevent a packet containing both messages from standing in for the later one. */
    enum
    {
        kMaxOverhead = 128
    };
    const uint64_t deadline = gnsTestNowMs() + kCloseWaitMs;
    do
    {
        step();
        for (size_t i = 0; i < active->count_packets; ++i)
        {
            packet_t     packet = active->queue[i];
            const size_t size   = sbufGetLength(packet.buffer);
            if (packet.direction == direction && size >= message_size && size <= message_size + kMaxOverhead)
            {
                --active->count_packets;
                memoryMove(active->queue + i, active->queue + i + 1, (active->count_packets - i) * sizeof(packet));
                return packet;
            }
        }
        wwSleepMS(1);
    } while (gnsTestNowMs() < deadline);
    gnsRequire(false, "the fixture did not capture the expected data packet");
    return (packet_t) {0};
}

static bool receivingCarrierFinished(void)
{
    return ! lineIsAlive(active->receive_direction ? active->transport : active->carrier);
}

static bool receivingCarrierClosing(void)
{
    const unsigned direction = active->receive_direction;
    return receivingCarrierFinished() || tunnelFinishIsDeferred(direction ? active->client : active->server,
                                                                direction ? active->transport : active->carrier);
}

static void checkCarrierFinishDuringDelivery(bool forced)
{
    static fixture_t fixture;
    enum
    {
        kOpenReader,
        kPauseOnDelivery,
        kPauseWithParkedWrite,
        kReaderLeaves
    };
    for (unsigned mode = kOpenReader; mode <= (forced ? kPauseWithParkedWrite : kReaderLeaves); ++mode)
        for (unsigned direction = 0; direction < 2; ++direction)
        {
            openPair(&fixture, kDefaultSettings);
            sendBytes(0, 37);
            sendBytes(1, 41);
            gnsRequire(pumpUntil(transferDone), "the fixture did not complete its initial exchange");

            fixture.abort_receiving_carrier = forced;
            fixture.receive_direction       = direction;
            fixture.hold_wire               = true;
            const size_t prefix             = fixture.received[direction];
            sendBytes(direction, 251);
            const packet_t first = takeDataPacket(direction, 251);
            /* Fill one receive batch so the reentrant Finish also has a later batch to drain. */
            for (int i = 1; i < kGnsEngineReceiveBatch; ++i)
            {
                sendBytes(direction, 1);
            }
            sendBytes(direction, 577);
            const packet_t second = takeDataPacket(direction, 577);

            deliverPacket(second);
            gnsRequire(fixture.received[direction] == prefix, "a later message passed the gap in the reliable stream");
            line_t    *application  = direction ? fixture.app : fixture.service_line;
            tunnel_t  *reader       = direction ? fixture.source : fixture.service;
            line_t    *carrier      = direction ? fixture.transport : fixture.carrier;
            const bool parked_write = mode == kPauseWithParkedWrite || mode == kReaderLeaves;
            if (parked_write)
                wloopEnterOperation();
            else
                fixture.carrier_finish_trigger =
                    mode == kPauseOnDelivery ? kFinishCarrierOnDelivery : kFinishCarrierWithOpenConsumer;
            deliverPacket(first);
            size_t parked = 0;
            if (parked_write)
            {
                /* The first batch belongs to WW. The next one must still be held by GNS. */
                twfParkPayload(&fixture.write_gate, reader, application, ! direction);
                wloopLeaveOperation(getWorkerLoop(0));
                parked = lineQueuedCost(application, ! direction).bytes;
                gnsRequire(parked && prefix + parked < fixture.sent[direction] && fixture.received[direction] == prefix,
                           "the receive batch did not span the reader gate and the native session");
                gnsRequire(! fixture.wire_pauses[! direction], "the blocked reader stopped UDP ingress");
                finishCarrier(fixture.wire, carrier, ! direction);
            }
            if (mode == kReaderLeaves)
            {
                // EOF seals the stream behind the earlier WW write. No
                // Resume is coming for the private bytes still held by GNS.
                tunnel_drain_t write = {0};
                gnsRequire(tunnelFinishIsDeferred(direction ? fixture.client : fixture.server, carrier) &&
                               tunnelRetainDrain(reader, application, &write),
                           "expected a deferred carrier");
                tunnelCloseAfterInput(reader, application, ! direction);
                gnsRequire(! lineIsAlive(carrier) &&
                               tunnelRunDrain(&write, twfReleaseSessionWrite, &fixture.write_gate),
                           "reader departure stranded the carrier or canceled its earlier write");
            }
            else if (mode != kOpenReader && ! forced)
            {
                gnsRequire(pumpUntilWithin(receivingCarrierClosing, kCloseWaitMs) && lineIsAlive(carrier) &&
                               lineCanStartWork(application, reader) && ! fixture.app_finishes &&
                               ! fixture.service_finishes,
                           "carrier Finish abandoned a paused reader with a retained receive batch");
                const size_t accepted = fixture.received[direction] + parked;
                tunnelHoldPressure(reader, application, ! direction);
                gnsRequire(fixture.received[direction] == accepted && accepted < fixture.sent[direction] &&
                               ! tunnelReceiverPayloadPending(reader, application, ! direction) && lineIsAlive(carrier),
                           "unblocking did not drain exactly the earlier WW write under Pause");
                twfReleasePayload(&fixture.write_gate);
            }
            gnsRequire(pumpUntilWithin(receivingCarrierFinished, kCloseWaitMs) &&
                           fixture.carrier_finish_trigger == kNoCarrierFinishTrigger,
                       "the receiving carrier did not close from its callback");
            gnsRequire(! lineIsAlive(application) && carrier->aborting == forced && application->aborting == forced &&
                           ! tunnelPayloadPending(application, ! direction),
                       "the carrier or stream ended incorrectly");
            /* A forced stop skips the final receive pass even with an open reader. */
            if (forced)
            {
                gnsRequire((parked ? fixture.received[direction] == prefix : fixture.received[direction] > prefix) &&
                               fixture.received[direction] < fixture.sent[direction] && ! fixture.app_finishes &&
                               ! fixture.service_finishes,
                           "a retained native tail was lost before orderly completion");
            }
            else
            {
                const size_t expected = mode == kReaderLeaves ? prefix + parked : fixture.sent[direction];
                gnsRequire(fixture.received_at_finish[direction] == expected,
                           "Finish overtook received bytes after the reliable gap closed");
                gnsRequire(fixture.app_finishes == direction && fixture.service_finishes == 1U - direction,
                           "carrier loss did not finish and retire the exact application line");
            }
            gnsRequire(fixture.transport_finishes == 0 && fixture.carrier_finishes == 0 &&
                           lineIsAlive(direction ? fixture.carrier : fixture.transport),
                       "carrier loss reflected Finish or closed the independent peer's carrier");
            teardown();
        }
}

static void caseCarrierFinishDuringDelivery(void)
{
    checkCarrierFinishDuringDelivery(false);
    checkCarrierFinishDuringDelivery(true);
}

static void casePressure(void)
{
    static fixture_t fixture;
    openPair(&fixture, kDefaultSettings);
    /* A full reader holds decoded messages without stopping controls or ACKs. */
    tunnelHoldPressure(fixture.source, fixture.app, false);
    tunnelReleaseDownstreamInput(fixture.source, fixture.app);
    gnsRequire(! fixture.wire_pauses[0] && ! fixture.wire_resumes[0], "application pressure reached the UDP client");
    tunnelHoldPressure(fixture.service, fixture.service_line, true);
    tunnelReleaseUpstreamInput(fixture.service, fixture.service_line);
    gnsRequire(! fixture.wire_pauses[1] && ! fixture.wire_resumes[1], "service pressure reached the UDP server");
    /* A full carrier pauses the producer on the application side. */
    tunnelHoldPressure(fixture.wire, fixture.transport, true);
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(fixture.app_pauses == 1 && fixture.app_resumes == 1, "carrier pressure did not reach the application");
    tunnelHoldPressure(fixture.wire, fixture.carrier, false);
    tunnelReleaseDownstreamInput(fixture.wire, fixture.carrier);
    gnsRequire(fixture.service_pauses == 1 && fixture.service_resumes == 1,
               "carrier pressure did not reach the service");

    /* Two reasons at once. Five chunks above a 65536-byte limit start the client's own hold. */
    fixture.hold_wire = true;
    for (int i = 0; i < 5; ++i)
    {
        sendBytes(0, kChunk);
    }
    gnsRequire(pumpUntil(appPaused) && fixture.app_pauses == 2, "the local send hold did not pause the application");
    tunnelHoldPressure(fixture.wire, fixture.transport, true);
    gnsRequire(fixture.app_pauses == 2, "a second reason paused the application again");
    /* GNS counts message framing toward the threshold. The fifth
     * chunk can already be waiting in WW when the next write arrives. */
    const size_t queued = lineQueuedCost(fixture.app, true).bytes;
    sendBytes(0, 37);
    gnsRequire(tunnelReceiverPayloadPending(fixture.client, fixture.app, true) &&
                   lineQueuedCost(fixture.app, true).bytes == queued + 37 &&
                   lineInputCost(fixture.app, true).charge == lineQueuedCost(fixture.app, true).charge,
               "a later write entered the session during native pressure");
    /* Acknowledgements clear the local hold a moment after the last byte has arrived. The carrier is still paused,
     * so the application hears no resume however long the test waits; the wait only gives a wrong resume time to
     * show. */
    fixture.hold_wire = false;
    gnsRequire(pumpUntil(transferDone), "held bytes were not delivered");
    pumpFor(300);
    gnsRequire(fixture.app_resumes == 1, "clearing the local hold released the carrier's pause");
    gnsRequire(lineInputCost(fixture.app, true).charge == 0,
               "acknowledged writes retained application input during carrier pressure");
    tunnelReleaseUpstreamInput(fixture.wire, fixture.transport);
    gnsRequire(pumpUntil(appResumed) && fixture.app_resumes == 2,
               "the application was not resumed once both reasons cleared");
    teardown();
}

static void caseAdmissionDeadline(void)
{
    static fixture_t fixture;
    setup(&fixture, kShortHandshake);
    fixture.drop_wire    = true;
    const uint64_t begin = loopNowMs();
    openApp();
    gnsRequire(pumpUntil(carrierFinished), "a carrier without a native connection was not finished");
    gnsRequire(loopNowMs() >= begin + 600, "the server gave up before timeout-initial-ms");
    gnsRequire(fixture.service_inits == 0, "a service line was created without a native connection");
    /* Both sessions enforce their own deadline from creation. */
    gnsRequire(pumpUntil(appFinished), "the client's failed connect did not finish the application");
    gnsRequire(! lineIsAlive(fixture.transport) && fixture.transport_finishes == 1,
               "the client's carrier was not finished and destroyed");
    teardown();
}

/* Worker stop while the native handshake is in flight: the client waits for an answer to its first packet, and
 * the server has answered a carrier that has no service line yet. */
static void stopDuringHandshake(bool before_start)
{
    static fixture_t fixture;
    setup(&fixture, kDefaultSettings);
    fixture.hold_wire = true;
    openApp();
    gnsRequire(fixture.transport != NULL && fixture.carrier != NULL, "the client did not open its carrier");
    if (before_start)
    {
        gnsRequire(! wireHasPacket(), "native handshake preceded feedback on carrier Init");
        const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
        fixture.client->onWorkerQuiesce(fixture.client, 0, context);
        gnsTestStep();
        gnsRequire(! wireHasPacket() && lineIsAlive(fixture.transport), "startup wake ran after quiesce");
        fixture.client->onWorkerStop(fixture.client, 0, context);
        gnsTestStep();
        gnsRequire(! wireHasPacket() && ! lineIsAlive(fixture.transport) && fixture.transport_finishes == 1 &&
                       fixture.app_finishes == 1,
                   "stop lost the pre-start session");
        teardown();
        return;
    }
    gnsRequire(pumpUntil(wireHasPacket) && fixture.count_packets == 1 && fixture.queue[0].direction == 0,
               "the client did not send exactly one first packet");
    /* Give the server the packet and keep its answer on the wire. */
    sbuf_t *request       = fixture.queue[0].buffer;
    fixture.count_packets = 0;
    tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, request);
    gnsRequire(pumpUntil(serverAnswered), "the server did not answer the client's first packet");
    gnsRequire(fixture.service_inits == 0, "the server created a service line before the native handshake");
    const ww_lifecycle_context_t *context = wwLifecycleStartupRollback();
    fixture.client->onQuiesceRequest(fixture.client, context);
    fixture.server->onQuiesceRequest(fixture.server, context);
    fixture.client->onWorkerQuiesce(fixture.client, 0, context);
    fixture.server->onWorkerQuiesce(fixture.server, 0, context);
    fixture.client->onQuiesceWait(fixture.client, context);
    fixture.server->onQuiesceWait(fixture.server, context);
    gnsRequire(twfComponentTimers(getWorkerLoop(0)) == timers_at_start,
               "worker quiescence left a handshake timer attached");
    fixture.client->onWorkerStop(fixture.client, 0, context);
    fixture.server->onWorkerStop(fixture.server, 0, context);
    gnsRequire(! lineIsAlive(fixture.transport) && fixture.transport_finishes == 1,
               "the client's carrier survived a stop during the handshake");
    gnsRequire(fixture.app_finishes == 1 && fixture.carrier_finishes == 1,
               "a borrowed line's owner was not told at a stop during the handshake");
    gnsRequire(fixture.service_inits == 0 && fixture.service_finishes == 0,
               "a stop during the handshake created or finished a service line");
    teardown();
}

static void caseWorkerStopDuringHandshake(void)
{
    stopDuringHandshake(true);
    stopDuringHandshake(false);
}

static void caseConstructorErrors(void)
{
    static const struct
    {
        const char *json;
        bool        accepted;
    } cases[] = {
        {"{}", true},
        {"{\"settings\":{}}", true},
        {"{\"settings\":{\"nagle-time-us\":1000}}", true},
        {"{\"settings\":{\"nagle-time-us\":false}}", false},
        {"{\"settings\":\"x\"}", false},
        {"{\"settings\":[]}", false},
        {"{\"settings\":null}", false},
        {"{\"settings\":{\"send-mtu\":100}}", false},
        {"{\"settings\":{\"carrier-queue-limit\":0}}", false},
        {"{\"settings\":{\"send-rate\":\"x\"}}", false},
    };
    node_t nodes[] = {nodeGnsClientGet(), nodeGnsServerGet()};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        cJSON *json = cJSON_Parse(cases[i].json);
        gnsRequire(json != NULL, "fixture JSON failed to parse");
        for (size_t n = 0; n < ARRAY_SIZE(nodes); ++n)
        {
            nodes[n].node_settings_json = cJSON_GetObjectItemCaseSensitive(json, "settings");
            tunnel_t *tunnel            = nodes[n].createHandle(&nodes[n]);
            gnsRequire((tunnel != NULL) == cases[i].accepted, cases[i].json);
            if (tunnel != NULL)
            {
                tunnel->onDestroy(tunnel, wwLifecycleStartupRollback());
            }
        }
        cJSON_Delete(json);
    }
    for (size_t n = 0; n < ARRAY_SIZE(nodes); ++n)
    {
        memoryFree(nodes[n].type);
    }
}

#include "fixtures/protocols/reliable_pair_cases.h"

static bool reverseDrained(void)
{
    const unsigned side = ! active->receive_direction;
    return active->received[side] == active->sent[side] && (side ? serviceReady() : appReady());
}

static void casePausedDuplex(void)
{
    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
    {
        setup(&fixture, kSmallReceiver);
        openApp();
        if (! side)
            pauseApplicationReads(0);
        gnsRequire(pumpUntilWithin(serviceOpened, kCloseWaitMs), "a paused reader blocked the handshake");
        if (side)
            pauseApplicationReads(1);
        fixture.receive_direction = ! side;
        tunnel_t *reader          = side ? fixture.service : fixture.source;
        line_t   *reader_line     = side ? fixture.service_line : fixture.app;

        fixture.hold_wire = true;
        parkFinalUpload(side);
        // Exceed the decoded queue, reliable reassembly and first staged message together.
        sendBytes(! side, 32U * kChunk);
        fixture.hold_wire = false;
        gnsRequire(pumpUntilWithin(reverseDrained, kCloseWaitMs), "a paused reader stranded the reverse upload");
        gnsRequire(! fixture.received[! side] && ! tunnelReceiverPayloadPending(reader, reader_line, side) &&
                       ! fixture.wire_pauses[side] && ! fixture.wire_resumes[side],
                   "the held reader received a handoff or stopped UDP ingress");
        gnsRequire(! (side ? appReady() : serviceReady()), "the bounded native receiver acknowledged all input");
        tunnelReleaseInput(reader, reader_line, side);
        gnsRequire(pumpUntilWithin(transferDone, kCloseWaitMs) &&
                       pumpUntilWithin(side ? appReady : serviceReady, kCloseWaitMs),
                   "releasing a full reader did not recover all reliable bytes and ACKs");
        teardown();
    }
}

static void fillReceiveGap(unsigned direction)
{
    // Keep a first delivery in WW, then leave 512 bytes in the native message queue.
    active->hold_wire = true;
    sendBytes(direction, 921);
    deliverPacket(takeDataPacket(direction, 921));
    active->hold_wire = false;
    sendBytes(direction, 131072 - 512);
    gnsRequire(pumpUntilWithin(direction ? serviceReady : appReady, kCloseWaitMs),
               "the native receiver did not admit its initial messages");

    // The later packet is acknowledged across the gap. Filling it queues the
    // smaller message, but the larger one must stay in the reassembly buffer.
    active->hold_wire = true;
    sendBytes(direction, 251);
    const packet_t first = takeDataPacket(direction, 251);
    sendBytes(direction, 577);
    deliverPacket(takeDataPacket(direction, 577));
    deliverPacket(first);
    active->hold_wire = false;
}

static void casePeerCloseWhilePaused(void)
{
    static fixture_t fixture;
    for (unsigned side = 0; side < 2; ++side)
        for (unsigned gap = 0; gap < 2; ++gap)
        {
            openPair(&fixture, gap ? kSmallReceiver : kDefaultSettings);
            fixture.receive_direction = ! side;
            pauseApplicationReads(side);
            if (gap)
                fillReceiveGap(! side);
            else
                sendChunks(! side, kGnsEngineReceiveBatch + 3);
            finishApplication(! side);
            line_t   *carrier     = side ? fixture.carrier : fixture.transport;
            tunnel_t *reader      = side ? fixture.service : fixture.source;
            line_t   *reader_line = side ? fixture.service_line : fixture.app;
            gnsRequire(pumpUntilWithin(receivingCarrierClosing, kCloseWaitMs) && lineIsAlive(carrier) &&
                           lineHasCloseDeadline(carrier) && lineCanStartWork(reader_line, reader) &&
                           ! fixture.received[! side] && ! fixture.app_finishes && ! fixture.service_finishes,
                       "peer close did not retain the paused reader and its ordered drain");
            tunnelReleaseInput(reader, reader_line, side);
            gnsRequire(pumpUntilWithin(allFinished, kCloseWaitMs), "peer close did not finish its receive drain");
            char context[96];
            snprintf(context,
                     sizeof(context),
                     "bytes before Finish at the %s reader (%s)",
                     side ? "server" : "client",
                     gap ? "filled gap" : "multiple batches");
            TEST_EQUAL_SIZE(TEST_FAILURE_EXIT, fixture.received_at_finish[! side], fixture.sent[! side], context);
            gnsRequire(! reader_line->aborting && fixture.app_finishes == ! side && fixture.service_finishes == side &&
                           fixture.transport_finishes == 1 && fixture.carrier_finishes == 1,
                       "peer close did not finish each open side exactly once");
            teardown();
        }
}

int main(void)
{
    /* Two runtimes in one process: nothing of the first may be needed by, or left for, the second. */
    for (int runtime = 0; runtime < 2; ++runtime)
    {
        gnsTestRuntimeStart();
        timers_at_start = twfComponentTimers(getWorkerLoop(0));
        TEST_RUN_CASE(caseIncompatibleOffers);
        TEST_RUN_CASE(caseCarrierInitRefusal);
        TEST_RUN_CASE(caseCarrierResumeRevoked);
        TEST_RUN_CASE(caseFinishBehindSendGate);
        TEST_RUN_CASE(caseParkedCarrier);
        TEST_RUN_CASE(caseParkedService);
        TEST_RUN_CASE(caseTerminalHandoff);
        TEST_RUN_CASE(caseTransferAndOwnership);
        TEST_RUN_CASE(caseStartupWriteDuringRelease);
        TEST_RUN_CASE(caseClientStartupPressure);
#if defined(GNS_PAIR_TEST_WRAP)
        TEST_RUN_CASE(caseStartupWakeExpiry);
#endif
        TEST_RUN_CASE(caseClientStartupInterrupted);
        TEST_RUN_CASE(caseServiceEstDuringPromotion);
        TEST_RUN_CASE(caseServicePauseDuringPromotion);
        TEST_RUN_CASE(caseServiceFinishDuringPromotion);
        TEST_RUN_CASE(caseApplicationFinish);
        TEST_RUN_CASE(caseServiceFinish);
        TEST_RUN_CASE(caseCarrierFinishDuringClose);
        TEST_RUN_CASE(caseCarrierFinish);
        TEST_RUN_CASE(caseCarrierFinishDuringDelivery);
        TEST_RUN_CASE(casePressure);
        TEST_RUN_CASE(casePausedDuplex);
        TEST_RUN_CASE(casePeerCloseWhilePaused);
        TEST_RUN_CASE(caseAdmissionDeadline);
        TEST_RUN_CASE(caseWorkerStopDuringHandshake);
        TEST_RUN_CASE(caseConstructorErrors);
        TEST_RUN_CASE(caseWorkerQuiescesBeforePortClosure);
        gnsRequire(twfComponentTimers(getWorkerLoop(0)) == 0, "a timer survived worker drain");
        gnsTestRuntimeStop();
    }
    return 0;
}
