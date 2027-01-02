/*
 * Actual KcpClient/Server, real KCP/FEC and real worker timers. The fixture
 * owns application and shared UDP carrier lines; each node owns its split lines.
 * A controllable monotonic clock avoids wall-clock sleeps. Datagram capture,
 * selective loss, replay and pair reversal prove the requested wire event was
 * exercised. Ordinary cases share a running worker. Shutdown cases get a
 * fresh worker so admission stays closed through drain and teardown.
 * Every fixture checks KCP/FEC/timer/line settlement.
 * CTest: waterwall.kcp_session_unit and both line-failure unit entries.
 */
#include "session_fixture.h"
#include "KcpClient/interface.h"
#include "KcpCommon/session.h"
#include "KcpServer/interface.h"
#include "buffer_queue.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/session_reader.h"
#include "fixtures/worker_shutdown.h"
#include "net/tunnel_admission.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "settings_geometry_cases.h"
#include "test_assert.h"
#include "wevent.h"
#include "wloop_internal.h"

#ifdef WATERWALL_KCP_TEST_UDP_CONNECTOR
#include "fixtures/protocols/udp_carrier.h"
#endif

#define require(c, m) TEST_REQUIRE(TEST_FAILURE_EXIT, c, m)

enum
{
    kMaxConnections = 80,
    kMaxPackets     = 8192,
    kMaxSessions    = 160,
    kReceiveSize    = 5 * 1024 * 1024
};

typedef struct endpoint_s
{
    twf_session_reader_t source_reader, service_reader, transport_reader;
    line_t        *app, *transport, *service;
    kcp_session_t *client_session, *server_session;
    uint8_t        nonce[kKcpNonceSize];
    unsigned       app_finishes, service_finishes, transport_finishes, app_aborts, service_aborts;
    unsigned       establishments, pauses[2], resumes[2];
    size_t         received[2], received_at_finish[2], sent[2];
    bool                 app_closed, paused[2], service_est_sent;
} endpoint_t;
typedef struct packet_s
{
    sbuf_t     *buffer;
    endpoint_t *endpoint;
    unsigned    direction;
} packet_t;
typedef struct session_ref_s
{
    kcp_session_t *session;
    bool           client;
} session_ref_t;
typedef enum service_est_phase_e
{
    kEstOnServiceInit,
    kEstOnServicePause,
    kEstOnServicePayload,
    kEstManual
} service_est_phase_t;
typedef struct fixture_s
{
    twf_payload_gate_t   write_gate;
    line_t              *park_next_write;
    twf_session_reader_t carrier_reader;
    node_t          nodes[5];
    tunnel_t       *source, *client, *wire, *server, *service;
    tunnel_chain_t *chain;
    line_t         *carrier;
    line_t         *prior_carriers[kMaxConnections];
    unsigned        count_prior_carriers;
    bool            backlog_service_init;
    endpoint_t      endpoints[kMaxConnections];
    unsigned        count, service_inits, carrier_finishes;
    packet_t        queue[kMaxPackets];
    size_t          count_packets;
    buffer_queue_t *retained_payload;
    session_ref_t   sessions[kMaxSessions];
    unsigned        session_count;
    unsigned        drop_kind, drop_direction, drop_remaining, dropped;
    bool            drop_close, drop_close_ack, dropped_close, dropped_close_ack, saw_repeated_close;
    uint32_t        close_sequence;
    uint8_t         close_nonce[kKcpNonceSize];
    unsigned        close_direction, close_transmissions;
    bool            reverse, reversed, direct, early_service_output, early_service_finish, close_on_pressure;
    unsigned        send_mtu[2], largest_packet[2];
    unsigned        service_pressure_action, service_pressure_closes;
    bool            nested_service_payload;
    bool            watch_expired, shutdown_on_emit, shutdown_on_cleanup, nested_shutdown;
    bool            abort_on_ready, ready_aborted, close_seen[2], close_ack_before_other;
    unsigned        saved_ack_direction;
    unsigned        wire_pauses[2], wire_resumes[2], emitted[2];
    bool            resume_during_init, require_dead_carrier, close_on_resume, resume_during_pause;
    bool            pause_during_init;
    bool            require_dead_transport, require_dead_app;
    endpoint_t     *finish_sibling_service;

    unsigned expired_pushes, expired_acks;
    sbuf_t  *saved_close, *saved_hello, *saved_confirm, *saved_data, *saved_ack, *saved_parity;
    bool                finish_carrier_on_close, check_configured_peer;
    service_est_phase_t service_est_phase;
    bool                repeat_est;
    unsigned            carrier_est_relays;
    line_t             *reverse_est_reentry_service;
} fixture_t;

static fixture_t *active;
static uint64_t   clock_us = 100000000ULL;
static int        live_kcp, live_encoders, live_decoders;
static unsigned   fail_timer, fail_encoder, fail_decoder;
static unsigned   decoder_inputs;

unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return clock_us;
}
ikcpcb *__real_ikcp_create(IUINT32 conv, void *user);
ikcpcb *__wrap_ikcp_create(IUINT32 conv, void *user);
ikcpcb *__wrap_ikcp_create(IUINT32 conv, void *user)
{
    ikcpcb *result = __real_ikcp_create(conv, user);
    if (result)
        ++live_kcp;
    return result;
}
void __real_ikcp_release(ikcpcb *kcp);
void __wrap_ikcp_release(ikcpcb *kcp);
void __wrap_ikcp_release(ikcpcb *kcp)
{
    if (kcp)
        --live_kcp;
    __real_ikcp_release(kcp);
}
wtimer_t *__real_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout, uint32_t repeat)
{
    if (fail_timer)
    {
        --fail_timer;
        return NULL;
    }
    return __real_wtimerAdd(loop, cb, timeout, repeat);
}
kcp_fec_encoder_t *__real_kcpFecEncoderCreate(uint8_t data, uint8_t parity);
kcp_fec_encoder_t *__wrap_kcpFecEncoderCreate(uint8_t data, uint8_t parity);
kcp_fec_encoder_t *__wrap_kcpFecEncoderCreate(uint8_t data, uint8_t parity)
{
    if (fail_encoder)
    {
        --fail_encoder;
        return NULL;
    }
    kcp_fec_encoder_t *result = __real_kcpFecEncoderCreate(data, parity);
    if (result)
        ++live_encoders;
    return result;
}
kcp_fec_decoder_t *__real_kcpFecDecoderCreate(uint8_t data, uint8_t parity);
kcp_fec_decoder_t *__wrap_kcpFecDecoderCreate(uint8_t data, uint8_t parity);
kcp_fec_decoder_t *__wrap_kcpFecDecoderCreate(uint8_t data, uint8_t parity)
{
    if (fail_decoder)
    {
        --fail_decoder;
        return NULL;
    }
    kcp_fec_decoder_t *result = __real_kcpFecDecoderCreate(data, parity);
    if (result)
        ++live_decoders;
    return result;
}
void __real_kcpFecEncoderDestroy(kcp_fec_encoder_t **encoder);
void __wrap_kcpFecEncoderDestroy(kcp_fec_encoder_t **encoder);
void __wrap_kcpFecEncoderDestroy(kcp_fec_encoder_t **encoder)
{
    if (encoder && *encoder)
        --live_encoders;
    __real_kcpFecEncoderDestroy(encoder);
}
void __real_kcpFecDecoderDestroy(kcp_fec_decoder_t **decoder);
void __wrap_kcpFecDecoderDestroy(kcp_fec_decoder_t **decoder);
void __wrap_kcpFecDecoderDestroy(kcp_fec_decoder_t **decoder)
{
    if (decoder && *decoder)
        --live_decoders;
    __real_kcpFecDecoderDestroy(decoder);
}
bool __real_kcpFecDecodePacket(kcp_fec_decoder_t *, const uint8_t *, size_t, kcp_fec_emit_fn, void *);
bool __wrap_kcpFecDecodePacket(kcp_fec_decoder_t *, const uint8_t *, size_t, kcp_fec_emit_fn, void *);
bool __wrap_kcpFecDecodePacket(kcp_fec_decoder_t *decoder, const uint8_t *packet, size_t size, kcp_fec_emit_fn emit,
                               void *user)
{
    ++decoder_inputs;
    return __real_kcpFecDecodePacket(decoder, packet, size, emit, user);
}
kcp_session_t *__real_kcpSessionCreate(const kcp_config_t *, const kcp_callbacks_t *, void *, bool, const uint8_t *,
                                       const uint8_t *, const kcp_settings_t *);
kcp_session_t *__wrap_kcpSessionCreate(const kcp_config_t *, const kcp_callbacks_t *, void *, bool, const uint8_t *,
                                       const uint8_t *, const kcp_settings_t *);
kcp_session_t *__wrap_kcpSessionCreate(const kcp_config_t *config, const kcp_callbacks_t *callbacks, void *user,
                                       bool client, const uint8_t *cn, const uint8_t *sn,
                                       const kcp_settings_t *settings)
{
    kcp_session_t *result = __real_kcpSessionCreate(config, callbacks, user, client, cn, sn, settings);
    if (result && active)
    {
        require(active->session_count < kMaxSessions, "inspection session list exceeded its bound");
        kcpSessionRetain(result);
        active->sessions[active->session_count++] = (session_ref_t) {result, client};
    }
    return result;
}

static sbuf_t *copyPacket(sbuf_t *packet)
{
    size_t  length = sbufGetLength(packet);
    sbuf_t *copy   = bufferpoolGetBestFit(getCurrentWorkerBufferPool(), length, 0);
    memcpy(sbufGetMutablePtr(copy), sbufGetRawPtr(packet), length);
    sbufSetLength(copy, length);
    return copy;
}
static endpoint_t *byApp(line_t *line)
{
    for (unsigned i = 0; i < active->count; ++i)
        if (active->endpoints[i].app == line)
            return &active->endpoints[i];
    require(false, "application callback used a foreign line");
    return NULL;
}
static endpoint_t *byTransport(line_t *line)
{
    for (unsigned i = 0; i < active->count; ++i)
        if (active->endpoints[i].transport == line)
            return &active->endpoints[i];
    require(false, "wire callback used a foreign transport");
    return NULL;
}
static endpoint_t *byService(line_t *line)
{
    for (unsigned i = 0; i < active->count; ++i)
        if (active->endpoints[i].service == line)
            return &active->endpoints[i];
    require(false, "service callback preceded its Init");
    return NULL;
}
static void twfReaderProgress(tunnel_t *owner, line_t *line)
{
    discard twfLinkedTurn(owner, line);
    if (owner == active->source)
        twfCheckReader(&byApp(line)->source_reader, owner, line);
    else if (owner == active->service)
        twfCheckReader(&byService(line)->service_reader, owner, line);
    else if (line == active->carrier)
    {
        if (tunnelNotified(owner, line, true, kNotifyTurn))
        {
            tunnelCloseFrom(owner, line);
            return;
        }
        twfCheckReader(&active->carrier_reader, owner, line);
    }
    else
        twfCheckReader(&byTransport(line)->transport_reader, owner, line);
}

static endpoint_t *byNonce(const uint8_t *nonce)
{
    for (unsigned i = 0; i < active->count; ++i)
        if (memcmp(active->endpoints[i].nonce, nonce, kKcpNonceSize) == 0)
            return &active->endpoints[i];
    return NULL;
}
static void refreshSessions(void)
{
    for (unsigned i = 0; i < active->session_count; ++i)
    {
        session_ref_t *entry = &active->sessions[i];
        endpoint_t    *ep    = byNonce(kcpSessionClientNonce(entry->session));
        if (ep)
        {
            if (entry->client)
                ep->client_session = entry->session;
            else
                ep->server_session = entry->session;
        }
    }
}
static void closeApp(endpoint_t *ep)
{
    if (! lineIsAlive(ep->app))
        return;
    ep->app_closed = true;
    tunnelCloseFrom(active->source, ep->app);
    require(! lineCanStartWork(ep->app, active->source), "closed application admitted work");
}
static void closeService(endpoint_t *ep)
{
    require(ep->service && lineIsAlive(ep->service), "service close has no owned live line");
    tunnelCloseFrom(active->service, ep->service);
    require(! lineCanStartWork(ep->service, active->service), "closed service admitted work");
}
static void appFinish(tunnel_t *t, line_t *line)
{
    require(t == active->source, "unexpected application owner");
    endpoint_t *ep = byApp(line);
    require(++ep->app_finishes == 1 && ! ep->app_closed, "application was finished more than once");
    ep->received_at_finish[1] = ep->received[1];
    if (active->require_dead_transport)
        require(! lineIsAlive(ep->transport), "application Finish ran before owned transport retirement");
}
static void appEst(tunnel_t *t, line_t *line)
{
    require(t == active->source && lineIsAlive(line), "Est reached a retired or foreign application");
    endpoint_t *ep = byApp(line);
    if (++ep->establishments == 1 && active->repeat_est)
        tunnelPrevDownstreamEst(active->wire, ep->transport);
}
static void signalServiceEst(tunnel_t *t, line_t *line, service_est_phase_t phase)
{
    endpoint_t *ep = byService(line);
    if (active->service_est_phase != phase || ep->service_est_sent)
        return;

    ep->service_est_sent = true;
    unsigned before      = active->carrier_est_relays;
    if (active->repeat_est)
        active->reverse_est_reentry_service = line;
    tunnelPrevDownstreamEst(t, line);
    if (active->repeat_est)
        tunnelPrevDownstreamEst(t, line);
    require(active->carrier_est_relays == before, "service Est interrupted an upstream handler");
}
static void checkPayload(endpoint_t *ep, unsigned direction, line_t *line, sbuf_t *payload)
{
    require(sbufGetHeadroom(payload) >= bufferpoolGetLargeBufferPadding(lineGetBufferPool(line)) &&
                sbufGetAllocationCharge(payload) <= sbufGetLength(payload) + 1 + kKcpFlightChargeSlack,
            "KCP record lost reserved headroom or retained excessive pool capacity");
    const uint8_t *bytes = sbufGetRawPtr(payload);
    for (size_t i = 0; i < sbufGetLength(payload); ++i)
        require(bytes[i] == (uint8_t) ((ep->received[direction] + i) * 29U + 17U),
                "application payload changed or reordered");
    ep->received[direction] += sbufGetLength(payload);
    lineReuseBuffer(line, payload);
}
/* Model the adapter becoming busy after KCP has handed off this record.
 * Closing the gate beforehand would leave the record inside KCP. */
static input_result_t parkAcceptedWrite(tunnel_t *t, line_t *line, input_t *input)
{
    active->park_next_write = NULL;
    return twfParkCurrentWrite(&active->write_gate, t, line, t == active->service, input);
}

static input_result_t appPayload(tunnel_t *t, line_t *line, input_t *input)
{
    require(t == active->source, "unexpected reply target");
    if (active->park_next_write == line)
        return parkAcceptedWrite(t, line, input);
    checkPayload(byApp(line), 1, line, inputTake(input));
    return kInputReady;
}
static input_result_t servicePayload(tunnel_t *t, line_t *line, input_t *input)
{
    require(t == active->service, "unexpected service target");
    if (active->park_next_write == line)
        return parkAcceptedWrite(t, line, input);
    signalServiceEst(t, line, kEstOnServicePayload);
    checkPayload(byService(line), 0, line, inputTake(input));
    return kInputReady;
}
static void sendBytes(endpoint_t *ep, unsigned direction, size_t size);
static void serviceFinish(tunnel_t *t, line_t *line)
{
    require(t == active->service, "unexpected service Finish target");
    if (active->require_dead_carrier)
        require(! lineIsAlive(active->carrier), "service Finish ran before borrowed carrier owner closed admission");
    endpoint_t *ep = byService(line);
    require(++ep->service_finishes == 1, "service finished more than once");
    ep->received_at_finish[0] = ep->received[0];
}

static void requestPairShutdown(void)
{
    active->client->onQuiesceRequest(active->client);
    active->server->onQuiesceRequest(active->server);
}

static void applicationCleanup(tunnel_t *self, line_t *line, line_cleanup_reason_t reason)
{
    if (active->shutdown_on_cleanup)
    {
        require(reason == kLineCleanupNormal, "shutdown request did not start in normal cleanup");
        active->shutdown_on_cleanup = false;
        requestPairShutdown();
    }
    if (reason != kLineCleanupAbort)
        return;
    if (self == active->source)
    {
        endpoint_t *ep = byApp(line);
        require(! ep->app_finishes && ++ep->app_aborts == 1, "client Abort followed successful Finish");
        if (active->require_dead_transport)
            require(! lineCanStartWork(ep->transport, active->client),
                    "application Abort preceded transport withdrawal");
        return;
    }
    require(self == active->service, "wrong service terminal target");
    endpoint_t *ep = byService(line);
    require(! ep->service_finishes && ++ep->service_aborts == 1, "service Abort followed successful Finish");
    if (active->require_dead_carrier)
        require(! lineCanStartWork(active->carrier, active->server), "service Abort preceded carrier withdrawal");
    endpoint_t *sibling = active->finish_sibling_service;
    if (sibling)
    {
        active->finish_sibling_service = NULL;
        require(sibling != ep && ! kcpSessionIsAlive(sibling->server_session) &&
                    ! lineCanStartWork(sibling->service, active->service),
                "sibling driver or application remained active at first carrier-loss cleanup");
    }
}

static void appReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        discard     t;
        endpoint_t *ep = byApp(line);
        ++ep->pauses[0];
        ep->paused[0] = true;
        if (active->close_on_pressure)
            closeApp(ep);
        return;
    }

    discard     t;
    endpoint_t *ep = byApp(line);
    ++ep->resumes[0];
    ep->paused[0] = false;
    if (active->close_on_resume)
        closeApp(ep);
}

enum
{
    kServicePressureNone,
    kServicePressureFillSibling,
    kServicePressureFinishCarrier,
    kServicePressureNestedPayload,
    kServicePressureFinishOnPause,
    kServicePressureFinishOnResume
};

static void sendBytes(endpoint_t *ep, unsigned direction, size_t size)
{
    line_t *line = direction ? ep->service : ep->app;
    require(line && lineIsAlive(line), "sending on a retired application/service");
    sbuf_t *payload = bufferpoolGetBestFit(lineGetBufferPool(line), size, 0);
    for (size_t i = 0; i < size; ++i)
        sbufGetMutablePtr(payload)[i] = (uint8_t) ((ep->sent[direction] + i) * 29U + 17U);
    sbufSetLength(payload, size);
    ep->sent[direction] += size;
    if (direction)
        tunnelPrevDownstreamPayload(active->service, line, payload);
    else
        tunnelNextUpstreamPayload(active->source, line, payload);
}
static void checkMetadata(line_t *copy, line_t *original, bool udp)
{
    require(copy != original && lineGetWID(copy) == lineGetWID(original) && copy->pools == original->pools,
            "split line changed worker or chain pool");
    address_context_t *dest        = lineGetDestinationAddressContext(copy);
    address_context_t *source_dest = lineGetDestinationAddressContext(original);
    require(addresscontextIsDomain(dest) && ! strcmp(dest->domain, "session.fixture") &&
                dest->domain != source_dest->domain && ! dest->domain_constant && dest->port == 12345,
            "split line lost routing domain ownership or destination port");
    require(addresscontextClassifyTransport(dest) == (udp ? kAddressContextTransportUdp : kAddressContextTransportTcp),
            "split line published incorrect transport protocol");
    require(addresscontextDestinationIsPinned(source_dest) && addresscontextIsResolverDns(source_dest),
            "split line changed the original destination flags");
    require(addresscontextDestinationIsPinned(dest) == ! udp && addresscontextIsResolverDns(dest) == ! udp,
            "destination flags did not follow the logical application flow");
    require(dest->detected_protocols == kAddressContextProtocolTls, "split line lost detected-protocol metadata");
    require(copy->routing_context.local_listener_port == 34567 && copy->routing_context.peer_source_port == 45678,
            "split line lost listener/peer port context");
    require(lineGetUserAuthCount(copy) == 1 && lineHasAuthenticatedUsername(copy, "fixture-user"),
            "split line lost authenticated credentials");
    require(copy->prefer_ordinary_read_upstream && copy->prefer_ordinary_read_downstream && lineIsFallback(copy),
            "split line lost routing/read policy fields");
    require(lineHasPeerWriteShutdown(copy) && lineHasPeerWriteShutdown(original),
            "split line lost the detected fallback peer write shutdown");
}
static void serviceReads(tunnel_t *t, line_t *line, bool stopped)
{
    if (stopped)
    {

        require(t == active->service && lineIsAlive(line), "Pause reached a retired or foreign service");
        endpoint_t *ep = byService(line);
        ++ep->pauses[1];
        ep->paused[1] = true;
        signalServiceEst(t, line, kEstOnServicePause);
        if (active->resume_during_pause)
        {
            active->resume_during_pause = false;
            tunnelReleaseDownstreamInput(active->wire, active->carrier);
        }
        if (active->service_pressure_action == kServicePressureFillSibling)
        {
            active->service_pressure_action = kServicePressureNone;
            require(active->count == 2, "sibling pressure requires exactly two services");
            endpoint_t *sibling = ep == &active->endpoints[0] ? &active->endpoints[1] : &active->endpoints[0];
            sendBytes(sibling, 1, 70001);
        }
        if (active->service_pressure_action == kServicePressureFinishCarrier)
        {
            /* Interrupt the pressure relay on the carrier owner's next turn. */
            active->service_pressure_action = kServicePressureNone;
            require(tunnelRequestTurn(active->wire, active->carrier, true, false), "carrier close turn refused");
            return;
        }
        if (active->service_pressure_action == kServicePressureFinishOnPause)
        {
            ++active->service_pressure_closes;
            closeService(ep);
        }
        else if ((active->service_pressure_action == kServicePressureNestedPayload ||
                  active->service_pressure_action == kServicePressureFinishOnResume) &&
                 ! active->nested_service_payload)
        {
            active->nested_service_payload = true;
            sendBytes(ep, 1, 4097);
        }
        return;
    }

    require(t == active->service && lineIsAlive(line), "Resume reached a retired or foreign service");
    endpoint_t *ep = byService(line);
    ++ep->resumes[1];
    ep->paused[1] = false;
    if (active->service_pressure_action == kServicePressureFinishOnResume)
    {
        require(ikcp_waitsnd(kcpSessionControlBlock(ep->server_session)) < 2,
                "Resume preceded release of the server's local KCP pressure");
        ++active->service_pressure_closes;
        closeService(ep);
    }
}

static void serviceInit(tunnel_t *t, line_t *line)
{
    require(t == active->service && line != active->carrier, "server reused the borrowed carrier as its service line");
    refreshSessions();
    endpoint_t *ep = NULL;
    for (unsigned i = 0; i < active->count; ++i)
        if (! active->endpoints[i].service && active->endpoints[i].server_session)
        {
            ep = &active->endpoints[i];
            break;
        }
    require(ep != NULL, "service Init lacks a published matching session");
    ep->service = line;
    twfOpenReader(&ep->service_reader, t, line, false, serviceReads);
    checkMetadata(line, active->carrier, false);
    lineRef(line);
    ++active->service_inits;
    require(lineGetWID(line) == 0, "service line moved workers");
    signalServiceEst(t, line, kEstOnServiceInit);
    if (active->early_service_output)
        sendBytes(ep, 1, 130001);
    if (active->pause_during_init)
        tunnelHoldPressure(active->wire, active->carrier, false);
    if (active->resume_during_init)
        tunnelReleaseDownstreamInput(active->wire, active->carrier);
    if (active->early_service_finish)
        closeService(ep);
}
static uint32_t le32(const uint8_t *bytes)
{
    return (uint32_t) bytes[0] | (uint32_t) bytes[1] << 8 | (uint32_t) bytes[2] << 16 | (uint32_t) bytes[3] << 24;
}
static void deliver(packet_t packet)
{
    line_t *carrier = packet.direction == 0 ? active->carrier : packet.endpoint ? packet.endpoint->transport : NULL;
    // UDP ingress drops an arrival when its peer is paused. It cannot
    // preserve that datagram for a later release or inspect its KCP session.
    if (! carrier || ! lineIsAlive(carrier) || tunnelConsumerPaused(active->wire, carrier, ! packet.direction))
    {
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), packet.buffer);
        return;
    }
    if (packet.direction == 0)
        tunnelNextUpstreamPayload(active->wire, carrier, packet.buffer);
    else
        tunnelPrevDownstreamPayload(active->wire, carrier, packet.buffer);
}
static void queueWire(unsigned direction, endpoint_t *ep, sbuf_t *packet)
{
    kcp_wire_t wire;
    ++active->emitted[direction];
    require(kcpWireDecode(sbufGetRawPtr(packet), sbufGetLength(packet), &wire), "node emitted an invalid envelope");
    require(sbufGetHeadroom(packet) >= bufferpoolGetLargeBufferPadding(getCurrentWorkerBufferPool()) &&
                sbufGetAllocationCharge(packet) <= sbufGetLength(packet) + kKcpFlightChargeSlack,
            "KCP datagram lost reserved headroom or retained excessive pool capacity");
    const unsigned packet_size        = sbufGetLength(packet) + 28U;
    active->largest_packet[direction] = max(active->largest_packet[direction], packet_size);
    require(packet_size <= active->send_mtu[direction],
            "outer envelope/FEC exceeds the emitting node's configured send MTU");
    if (direction == 0)
    {
        memcpy(ep->nonce, wire.client_nonce, kKcpNonceSize);
        if (wire.kind == kKcpHello && ! active->saved_hello)
            active->saved_hello = copyPacket(packet);
        if (wire.kind == kKcpConfirm && ! active->saved_confirm)
            active->saved_confirm = copyPacket(packet);
        if ((wire.kind == kKcpWirePacket || wire.kind == kKcpWireFec) && ! active->saved_data)
            active->saved_data = copyPacket(packet);
    }
    if (active->drop_remaining && wire.kind == active->drop_kind && direction == active->drop_direction)
    {
        --active->drop_remaining;
        ++active->dropped;
        lineReuseBuffer(active->carrier, packet);
        return;
    }
    if ((active->drop_close || active->drop_close_ack) && wire.kind == kKcpWireFec && wire.body_len >= 6 &&
        wire.body[4] == 0xf2 && wire.body[5] == 0)
    {
        /* Drop repair shards too, so recovery proves KCP's retry/ACK path. */
        lineReuseBuffer(active->carrier, packet);
        return;
    }
    if (wire.kind == kKcpWireFec && wire.body_len >= 6 && wire.body[4] == 0xf2 && ! active->saved_parity)
        active->saved_parity = copyPacket(packet);
    const uint8_t *inner  = wire.body;
    size_t         length = wire.body_len;
    /* FEC data shards contain the original KCP packet after their 8-byte header. */
    if (wire.kind == kKcpWireFec && length >= 8 && inner[4] == 0xf1 && inner[5] == 0x00)
    {
        inner += 8;
        length -= 8;
    }
    else if (wire.kind != kKcpWirePacket)
        length = 0;
    bool is_close = false, acknowledges_close = false;
    for (size_t at = 0; at + 24 <= length;)
    {
        uint32_t body = le32(inner + at + 20);
        if (active->watch_expired && direction == 0)
        {
            if (inner[at + 4] == 81)
                ++active->expired_pushes;
            if (inner[at + 4] == 82)
                ++active->expired_acks;
        }
        if (body > length - at - 24)
            break;
        if (inner[at + 4] == 81 && body == 1 && inner[at + 24] == kKcpFrameClose)
        {
            is_close                      = true;
            active->close_seen[direction] = true;
            if (! active->close_transmissions)
            {
                active->close_sequence = le32(inner + at + 12);
                memcpy(active->close_nonce, wire.client_nonce, kKcpNonceSize);
                active->close_direction = direction;
            }
            if (active->close_direction == direction)
            {
                ++active->close_transmissions;
                active->saw_repeated_close = active->close_transmissions > 1;
            }
            if (! active->saved_close)
                active->saved_close = copyPacket(packet);
        }
        // Every command carries the cumulative ACK, including reverse DATA.
        if (active->close_transmissions && direction != active->close_direction &&
            ! memcmp(active->close_nonce, wire.client_nonce, kKcpNonceSize) &&
            ((inner[at + 4] == 82 && le32(inner + at + 12) == active->close_sequence) ||
             le32(inner + at + 16) > active->close_sequence))
            acknowledges_close = true;
        at += 24U + body;
    }
    for (size_t at = 0; at + 24 <= length;)
    {
        uint32_t body = le32(inner + at + 20);
        if (body > length - at - 24)
            break;
        if (inner[at + 4] == 82 && ! active->saved_ack)
        {
            active->saved_ack           = copyPacket(packet);
            active->saved_ack_direction = direction;
        }
        at += 24U + body;
    }
    if (acknowledges_close && ep)
    {
        kcp_session_t *receiver = direction ? ep->server_session : ep->client_session;
        line_t        *app      = direction ? ep->service : ep->app;
        tunnel_t      *node     = direction ? active->server : active->client;
        tunnel_t      *reader   = direction ? active->service : active->source;
        require(receiver && kcpSessionSendDeadline(receiver) != 0 && app,
                "CLOSE ACK was published before the closing deadline was fixed");
        // Read EOF seals the edge immediately. The adapter can remain
        // attached to drain an earlier reply while KCP acknowledges CLOSE.
        if (lineCanStartWork(app, node))
            require(! lineCanStartWork(app, reader) && tunnelOutputSealed(node, app, direction) &&
                        ! tunnelCanSend(node, app, direction),
                    "CLOSE ACK was published while the application could still receive data");
        if (! active->close_seen[direction])
            active->close_ack_before_other = true;
    }
    if (active->abort_on_ready && direction == 1 && wire.kind == kKcpReady)
    {
        active->abort_on_ready = false;
        active->ready_aborted  = true;
        lineReuseBuffer(active->carrier, packet);
        tunnelCloseFrom(active->wire, active->carrier);
        tunnelCloseFrom(active->wire, ep->transport);
        require(! lineCanStartWork(active->carrier, active->wire) && ! lineCanStartWork(ep->transport, active->wire),
                "READY abort did not close both wire admissions");
        return;
    }
    if (is_close && active->finish_carrier_on_close)
    {
        active->finish_carrier_on_close = false;
        line_t *carrier                 = direction ? active->carrier : ep->transport;
        lineReuseBuffer(carrier, packet);
        tunnelCloseFrom(active->wire, carrier);
        return;
    }
    if (is_close && active->drop_close && ! active->dropped_close)
    {
        active->dropped_close = true;
        lineReuseBuffer(active->carrier, packet);
        return;
    }
    if (acknowledges_close && active->drop_close_ack && ! active->dropped_close_ack)
    {
        active->dropped_close_ack = true;
        lineReuseBuffer(active->carrier, packet);
        return;
    }
    if (active->backlog_service_init && direction == 0 && wire.kind == kKcpConfirm)
    {
        active->backlog_service_init = false;
        // CONFIRM's locally admitted READY and independent service Init
        // can both progress despite unrelated transport notifications.
        deliver((packet_t) {packet, ep, direction});
        // Cross a worker yield within this line's control allowance.
        for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(active->wire, ep->transport);
        require(lineCanStartWork(ep->transport, active->wire) && lineCanStartWork(active->carrier, active->wire),
                "transport notifications closed the wire before service startup");
        return;
    }
    packet_t queued = {packet, ep, direction};
    if (active->direct)
        deliver(queued);
    else
    {
        require(active->count_packets < kMaxPackets, "fixture datagram queue exceeded its bound");
        active->queue[active->count_packets++] = queued;
        if (active->shutdown_on_emit)
        {
            active->shutdown_on_emit = false;
            active->nested_shutdown  = true;
            requestPairShutdown();
            /* The worker performs Stop only after this callback returns. */
        }
    }
}
static input_result_t wireUp(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    require(t == active->wire, "unexpected wire target");
    queueWire(0, byTransport(line), packet);
    return kInputReady;
}
static input_result_t wireDown(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    require(t == active->wire && line == active->carrier, "server sent on a foreign carrier");
    kcp_wire_t wire;
    require(kcpWireDecode(sbufGetRawPtr(packet), sbufGetLength(packet), &wire), "server envelope invalid");
    queueWire(1, byNonce(wire.client_nonce), packet);
    return kInputReady;
}
static void carrierFinish(tunnel_t *t, line_t *line)
{
    require(t == active->wire && line == active->carrier, "carrier Finish mapped to a foreign line");
    ++active->carrier_finishes;
}
static void transportFinish(tunnel_t *t, line_t *line)
{
    discard     t;
    endpoint_t *ep = byTransport(line);
    ++ep->transport_finishes;
    if (active->require_dead_app)
        require(! lineIsAlive(ep->app), "transport Finish ran before the application owner destroyed its line");
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped);

static void wireInit(tunnel_t *t, line_t *line)
{
    require(t == active->wire, "unexpected transport Init");
    endpoint_t *ep = &active->endpoints[active->count - 1];
    require(ep->transport == NULL && line != ep->app,
            "client did not split its borrowed application and owned carrier");
    ep->transport = line;
    twfOpenReader(&ep->transport_reader, t, line, false, wireReads);
    checkMetadata(line, ep->app, true);
#ifdef WATERWALL_KCP_TEST_UDP_CONNECTOR
    if (active->check_configured_peer)
        twfCheckConfiguredUdpPeer(line, 23456);
#endif
    lineRef(line);
    require(lineGetWID(line) == lineGetWID(ep->app), "client transport moved workers");
    if (! active->carrier || ! lineIsAlive(active->carrier))
    {
        if (active->carrier)
            active->prior_carriers[active->count_prior_carriers++] = active->carrier;
        active->carrier = twfObservedLine(t);
        addresscontextCopy(lineGetSourceAddressContext(active->carrier), lineGetSourceAddressContext(line));
        addresscontextCopy(lineGetDestinationAddressContext(active->carrier), lineGetDestinationAddressContext(line));
        addresscontextSetDestinationPinned(lineGetDestinationAddressContext(active->carrier), true);
        addresscontextSetResolverDns(lineGetDestinationAddressContext(active->carrier), true);
        active->carrier->routing_context.local_listener_port = 34567;
        active->carrier->routing_context.peer_source_port    = 45678;
        lineCopyUsers(active->carrier, line);
        active->carrier->prefer_ordinary_read_upstream = active->carrier->prefer_ordinary_read_downstream = true;
        lineMarkFallback(active->carrier);
        lineMarkPeerWriteShutdown(active->carrier);
        tunnelNextUpstreamInit(t, active->carrier);
        twfOpenReader(&active->carrier_reader, t, active->carrier, true, wireReads);
        require(active->service_inits == 0 || active->count > 1, "carrier Init eagerly initialized a service");
        require(! lineCanStartWork(active->carrier, active->server), "fresh carrier Init nested into wire Init");
    }
    tunnelPrevDownstreamEst(t, line);
    if (active->repeat_est)
        tunnelPrevDownstreamEst(t, line);
}
static void wireEst(tunnel_t *t, line_t *line)
{
    require(t == active->wire && line == active->carrier && lineIsAlive(line),
            "service Est reached a retired or foreign carrier");
    ++active->carrier_est_relays;
    if (active->reverse_est_reentry_service != NULL)
    {
        line_t *service                     = active->reverse_est_reentry_service;
        active->reverse_est_reentry_service = NULL;
        tunnelPrevDownstreamEst(active->service, service);
    }
}

static void wireReads(tunnel_t *t, line_t *line, bool stopped)
{
    require(t == active->wire, "wire pressure reached a foreign node");
    const bool server = line == active->carrier;
    if (stopped)
        ++active->wire_pauses[server];
    else
        ++active->wire_resumes[server];
}

static void requireStateZero(line_t *line, tunnel_t *tunnel);

/* Let a whole flight reach the wire without advancing the simulated clock.
 * Only external test roots use this, never a tunnel or native callback. */
static void dispatchTurns(void)
{
    /* In direct mode each datagram crosses the wire and enters its peer,
     * which may return both an application record and a wire ACK. */
    const unsigned max_turns = 6 * kMaxPackets / kTunnelDispatchQuantum;
    /* The endpoint also yields after its handoff quota. Run that
     * continuation before deciding which datagrams this flight contains. */
    for (unsigned i = 0; i < max_turns && ! list_empty(&getWorkerLoop(0)->deferred); ++i)
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(list_empty(&getWorkerLoop(0)->deferred), "admitted KCP flight did not settle");
}

static void flushWire(void)
{
    const size_t count = active->count_packets;
    packet_t    *batch = memoryAllocate(count * sizeof(*batch) + 1);
    memcpy(batch, active->queue, count * sizeof(*batch));
    active->count_packets = 0;
    for (size_t i = 0; i < count; i += 2)
    {
        if (active->reverse && i + 1 < count)
        {
            active->reversed = true;
            deliver(batch[i + 1]);
            deliver(batch[i]);
        }
        else
        {
            deliver(batch[i]);
            if (i + 1 < count)
                deliver(batch[i + 1]);
        }
    }
    memoryFree(batch);
    refreshSessions();
}
static void advance(unsigned ms)
{
    /* Do not convert a pending owner wake into a fake network delay. */
    dispatchTurns();
    clock_us += (uint64_t) ms * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    dispatchTurns();
    flushWire();
}
static void pump(unsigned ms)
{
    for (unsigned elapsed = 0; elapsed < ms; elapsed += 10)
        advance(min(10U, ms - elapsed));
}
/* Each settings suffix supplies JSON members with a leading comma, or is empty. */
static void setupWithPeerSettings(fixture_t *fixture, bool fec, unsigned client_close, unsigned server_close,
                                  unsigned client_mtu, unsigned server_mtu, const char *client_settings,
                                  const char *server_settings)
{
    memoryZero(fixture, sizeof(*fixture));
    active               = fixture;
    fixture->send_mtu[0] = client_mtu;
    fixture->send_mtu[1] = server_mtu;
    fixture->nodes[0]    = (node_t) {.type = stringDuplicate("FixtureSource"), .flags = kNodeFlagChainHead};
    fixture->nodes[1]    = nodeKcpClientGet();
    fixture->nodes[2]    = (node_t) {.type = stringDuplicate("FixtureWire")};
    fixture->nodes[3]    = nodeKcpServerGet();
    fixture->nodes[4]    = (node_t) {.type = stringDuplicate("FixtureService"), .flags = kNodeFlagChainEnd};
    for (unsigned i = 1; i <= 3; i += 2)
    {
        char settings[512];
        snprintf(
            settings,
            sizeof(settings),
            "{\"send-mtu\":%u,\"fec\":%s,\"fec-data-shards\":2,\"fec-parity-shards\":1,\"close-drain-timeout-ms\":%u,"
            "\"kcp-send-buffer-limit\":2%s}",
            i == 1 ? client_mtu : server_mtu,
            fec ? "true" : "false",
            i == 1 ? client_close : server_close,
            i == 1 ? client_settings : server_settings);
        cJSON *node_settings = cJSON_Parse(settings);
        require(node_settings != NULL, "fixture generated invalid KCP settings");
        if (! cJSON_HasObjectItem(node_settings, "ping-interval-ms"))
            cJSON_AddNumberToObject(node_settings, "ping-interval-ms", 100);
        if (! cJSON_HasObjectItem(node_settings, "no-recv-timeout-ms"))
            cJSON_AddNumberToObject(node_settings, "no-recv-timeout-ms", 2000);
        fixture->nodes[i].node_settings_json = node_settings;
    }
    fixture->source  = tunnelCreate(&fixture->nodes[0], 0, 0);
    fixture->client  = fixture->nodes[1].createHandle(&fixture->nodes[1]);
    fixture->wire    = tunnelCreate(&fixture->nodes[2], 0, 0);
    fixture->server  = fixture->nodes[3].createHandle(&fixture->nodes[3]);
    fixture->service = tunnelCreate(&fixture->nodes[4], 0, 0);
    require(fixture->source && fixture->client && fixture->wire && fixture->server && fixture->service,
            "paired tunnel construction failed");
    fixture->source->onLineCleanup = fixture->service->onLineCleanup = applicationCleanup;
    fixture->source->fnFinishD  = appFinish;
    fixture->source->fnEstD     = appEst;
    fixture->source->fnPayloadD                                      = appPayload;
    fixture->wire->fnInitU      = wireInit;
    fixture->wire->fnFinishU    = transportFinish;
    fixture->wire->fnEstD       = wireEst;
    fixture->wire->fnFinishD    = carrierFinish;
    fixture->wire->fnPayloadU   = wireUp;
    fixture->wire->fnPayloadD                                        = wireDown;
    fixture->service->fnInitU                           = serviceInit;
    fixture->service->fnPayloadU                        = servicePayload;
    fixture->service->fnFinishU                                      = serviceFinish;
    tunnel_t *tunnels[] = {fixture->source, fixture->client, fixture->wire, fixture->server, fixture->service};
    for (unsigned i = 1; i < ARRAY_SIZE(tunnels); ++i)
        tunnelBind(tunnels[i - 1], tunnels[i]);
    fixture->chain = twfChainCreate(tunnels, ARRAY_SIZE(tunnels), false);
}
static void setupWithSettings(fixture_t *fixture, bool fec, unsigned client_close, unsigned server_close,
                              unsigned client_mtu, unsigned server_mtu, const char *settings)
{
    setupWithPeerSettings(fixture, fec, client_close, server_close, client_mtu, server_mtu, settings, settings);
}
static void setupWithMtus(fixture_t *fixture, bool fec, unsigned client_close, unsigned server_close,
                          unsigned client_mtu, unsigned server_mtu)
{
    setupWithSettings(fixture, fec, client_close, server_close, client_mtu, server_mtu, "");
}
static void setup(fixture_t *fixture, bool fec, unsigned client_close, unsigned server_close, unsigned mtu)
{
    setupWithMtus(fixture, fec, client_close, server_close, mtu, mtu);
}
static endpoint_t *openApp(void)
{
    require(active->count < kMaxConnections, "connection fixture exceeded its bound");
    endpoint_t *ep = &active->endpoints[active->count++];
    ep->app        = twfObservedLine(active->source);
    require(
        addresscontextSetIpAddressPortProtocol(lineGetSourceAddressContext(ep->app), "127.0.0.2", 45678, IP_PROTO_TCP),
        "fixture source address setup failed");
    addresscontextDomainSetByString(lineGetDestinationAddressContext(ep->app), "session.fixture");
    addresscontextSetPort(lineGetDestinationAddressContext(ep->app), 12345);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(ep->app), IP_PROTO_TCP);
    addresscontextSetDestinationPinned(lineGetDestinationAddressContext(ep->app), true);
    addresscontextSetResolverDns(lineGetDestinationAddressContext(ep->app), true);
    lineGetDestinationAddressContext(ep->app)->detected_protocols |= kAddressContextProtocolTls;
    ep->app->routing_context.local_listener_port = 34567;
    ep->app->routing_context.peer_source_port    = 45678;
    lineAddAuthenticatedCredentials(ep->app, "fixture-user", "fixture-password");
    ep->app->prefer_ordinary_read_upstream = ep->app->prefer_ordinary_read_downstream = true;
    lineMarkFallback(ep->app);
    lineMarkPeerWriteShutdown(ep->app);
    tunnelNextUpstreamInit(active->source, ep->app);
    if (lineCanStartWork(ep->app, active->source))
        twfOpenReader(&ep->source_reader, active->source, ep->app, true, appReads);
    refreshSessions();
    return ep;
}
static void established(endpoint_t *ep)
{
    for (unsigned time = 0;
         time < 2500 && (! ep->service || ! ep->client_session || ! kcpSessionIsReady(ep->client_session));
         time += 10)
        advance(10);
    require(ep->service && lineIsAlive(ep->service), "handshake failed to initialize service");
    refreshSessions();
    require(kcpSessionIsReady(ep->client_session), "client readiness did not follow the matching READY");
}
static void requireStateZero(line_t *line, tunnel_t *tunnel)
{
    const uint8_t *state = lineGetState(line, tunnel);
    for (size_t i = 0; i < tunnel->lstate_size; ++i)
        require(state[i] == 0, "retired line kept nonzero node state");
}
static void releaseFixture(void)
{
    for (size_t i = 0; i < active->count_packets; ++i)
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), active->queue[i].buffer);
    active->count_packets = 0;
    sbuf_t *saved[]       = {active->saved_close,
                             active->saved_hello,
                             active->saved_confirm,
                             active->saved_data,
                             active->saved_ack,
                             active->saved_parity};
    for (unsigned i = 0; i < ARRAY_SIZE(saved); ++i)
        if (saved[i])
            bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), saved[i]);
    for (unsigned i = 0; i < active->session_count; ++i)
    {
        require(! kcpSessionIsAlive(active->sessions[i].session), "session survived fixture cleanup");
        kcpSessionRelease(active->sessions[i].session);
    }
    for (unsigned i = 0; i < active->count; ++i)
    {
        endpoint_t *ep = &active->endpoints[i];
        require(! lineIsAlive(ep->app), "fixture application survived owner cleanup");
        requireStateZero(ep->app, active->client);
        twfReleaseObservedLine(ep->app);
        if (ep->transport)
        {
            require(! lineIsAlive(ep->transport), "owned client transport survived cleanup");
            requireStateZero(ep->transport, active->client);
            twfReleaseObservedLine(ep->transport);
        }
        if (ep->service)
        {
            require(! lineIsAlive(ep->service), "owned server service survived cleanup");
            requireStateZero(ep->service, active->server);
            twfReleaseObservedLine(ep->service);
        }
    }
    if (active->carrier)
    {
        requireStateZero(active->carrier, active->server);
        twfReleaseObservedLine(active->carrier);
    }
    for (unsigned i = 0; i < active->count_prior_carriers; ++i)
        twfReleaseObservedLine(active->prior_carriers[i]);
    require(live_kcp == 0 && live_encoders == 0 && live_decoders == 0, "KCP/FEC resources survived terminal cleanup");
    tunnel_t *tunnels[] = {active->source, active->client, active->wire, active->server, active->service};
    twfChainDestroy(active->chain);
    for (unsigned i = 0; i < ARRAY_SIZE(tunnels); ++i)
        tunnels[i]->onDestroy(tunnels[i], wwLifecycleProcessShutdown());
    for (unsigned i = 0; i < ARRAY_SIZE(active->nodes); ++i)
    {
        cJSON_Delete(active->nodes[i].node_settings_json);
        memoryFree(active->nodes[i].type);
    }
    active = NULL;
}

/* Abort the two sides of the simulated network independently. An application
 * that already closed can still have a live transport waiting for an ACK. */
static void teardown(void)
{
    fail_timer = fail_encoder = fail_decoder = 0;
    for (unsigned i = 0; i < active->count; ++i)
    {
        endpoint_t *ep = &active->endpoints[i];
        if (lineIsAlive(ep->app))
            tunnelFailLine(active->source, ep->app);
        if (ep->transport && lineIsAlive(ep->transport))
            tunnelFailLine(active->wire, ep->transport);
    }
    if (active->carrier && lineIsAlive(active->carrier))
        tunnelFailLine(active->wire, active->carrier);
    dispatchTurns();
    releaseFixture();
}

static void applicationReadPressure(endpoint_t *ep, bool server, bool paused)
{
    if (server)
    {
        if (paused)
            tunnelHoldPressure(active->service, ep->service, true);
        else
            tunnelReleaseUpstreamInput(active->service, ep->service);
    }
    else if (paused)
        tunnelHoldPressure(active->source, ep->app, false);
    else
        tunnelReleaseDownstreamInput(active->source, ep->app);
}

static void caseConfiguredPeer(void)
{
    testCaseSet("pinned resolver flow uses configured KCP UDP peer");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    fixture.check_configured_peer = true;
    established(openApp());
    teardown();
}

static void caseBothReadersPaused(bool fec)
{
    testCaseSet("KCP keeps both zero windows alive until a reader resumes");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    applicationReadPressure(ep, false, true);
    applicationReadPressure(ep, true, true);
    sendBytes(ep, 0, 211);
    sendBytes(ep, 1, 347);
    pump(50);
    const ikcpcb *client = kcpSessionControlBlock(ep->client_session);
    const ikcpcb *server = kcpSessionControlBlock(ep->server_session);
    require(! client->rmt_wnd && ! server->rmt_wnd && ! ep->received[0] && ! ep->received[1],
            "either reader delivered DATA or failed to close its window");
    pump(4200);
    require(kcpSessionIsReady(ep->server_session) && kcpSessionIsReady(ep->client_session) && ! ikcp_waitsnd(client) &&
                ! ikcp_waitsnd(server),
            "zero windows blocked keepalives or left undeliverable pings in the send queue");
    applicationReadPressure(ep, false, false);
    pump(50);
    require(! ep->received[0] && ep->received[1] == 347 && server->rmt_wnd && ! client->rmt_wnd,
            "first window did not reopen independently");
    applicationReadPressure(ep, true, false);
    pump(50);
    require(ep->received[0] == 211 && ep->received[1] == 347 && client->rmt_wnd,
            "second window did not reopen or reordered delivery");
    teardown();
}

static void caseSharedCarrierSlowService(bool fec, bool terminal)
{
    testCaseSet(terminal ? "a paused KCP service can fail independently of its sibling"
                         : "a paused KCP service receives ACKs while its sibling transfers in both directions");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *slow = openApp();
    established(slow);
    endpoint_t *other = openApp();
    established(other);

    ikcpcb *receiver = kcpSessionControlBlock(slow->server_session);
    size_t *shared   = receiver->rcv_shared_bytes;
    require(shared && shared == kcpSessionControlBlock(other->server_session)->rcv_shared_bytes,
            "services do not share the carrier allowance");
    // Open the initial 128-segment sender window before the service stalls.
    sendBytes(slow, 1, 1);
    pump(50);
    applicationReadPressure(slow, true, true);
    applicationReadPressure(slow, true, true);
    applicationReadPressure(other, true, true);
    sendBytes(slow, 0, 350001);
    sendBytes(other, 0, 117);
    pump(50);
    require(*shared > 0 && ! fixture.wire_pauses[1] && ! slow->received[0] && ! other->received[0] &&
                ! kcpSessionControlBlock(slow->client_session)->rmt_wnd &&
                ! kcpSessionControlBlock(other->client_session)->rmt_wnd,
            "a service pause leaked to UDP or allowed a blocked DATA delivery");

    applicationReadPressure(other, true, false);
    applicationReadPressure(other, true, false);
    sendBytes(other, 1, 12001);
    sendBytes(slow, 1, 70001);
    require(kcpSessionIsPressured(slow->server_session), "reverse write did not need ACKs to resume");
    // Pass the 2-second receive timeout while valid traffic keeps both peers alive.
    pump(2100);
    require(kcpSessionIsAlive(slow->server_session) && kcpSessionIsAlive(slow->client_session) && ! slow->received[0] &&
                slow->received[1] == 70002 && slow->resumes[1] == 1 && ! kcpSessionIsPressured(slow->server_session) &&
                other->received[0] == 117 && other->received[1] == 12001 && ! fixture.wire_pauses[1],
            "one paused service blocked its reverse ACKs or a sibling on the same carrier");

    if (terminal)
    {
        kcpSessionAbort(slow->server_session, kKcpProtocolFailure);
        require(! lineIsAlive(slow->service) && slow->service_aborts == 1 && ! slow->received[0],
                "terminating a paused session delivered data or leaked its service");
    }
    else
    {
        applicationReadPressure(slow, true, false);
        pump(100);
        require(slow->received[0] == 350001 && kcpSessionControlBlock(slow->client_session)->rmt_wnd,
                "resuming a service lost buffered data or left its peer's window shut");
        closeService(slow);
        pump(100);
        require(kcpSessionCloseConfirmed(slow->server_session) && slow->app_finishes == 1,
                "recovered service did not finish normally");
    }
    require(! *shared, "the carrier retained bytes after recovery or session retirement");
    sendBytes(other, 0, 12001);
    pump(100);
    require(other->received[0] == other->sent[0] && lineIsAlive(fixture.carrier) && lineIsAlive(other->service) &&
                ! fixture.wire_pauses[1] && ! fixture.wire_resumes[1],
            "retiring a service interrupted its sibling on the shared carrier");
    teardown();
}

static void caseCloseWithPausedReader(bool server, bool peer_first)
{
    testCaseSet(peer_first ? "an in-flight CLOSE reaches a paused reader with no earlier DATA"
                           : "a paused reader's own Finish still drains multiple send windows");
    fixture_t fixture;
    setup(&fixture, false, 1200, 1200, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    const unsigned output = peer_first ? ! server : server;
    kcp_session_t *sender = output ? ep->server_session : ep->client_session;
    if (peer_first)
    {
        (output ? closeService : closeApp)(ep);
        dispatchTurns();
        require(fixture.saved_close && ! kcpSessionCloseConfirmed(sender), "expected an in-flight CLOSE");
        applicationReadPressure(ep, server, true);
    }
    else
    {
        enum
        {
            kFlightBytes = 130001,
            kSendWindow  = 8
        };
        applicationReadPressure(ep, server, true);
        ikcp_wndsize(kcpSessionControlBlock(sender), kSendWindow, 0);
        sendBytes(ep, output, kFlightBytes);
        pump(10);
        require(ikcp_waitsnd(kcpSessionControlBlock(sender)) > kSendWindow && ep->received[output] &&
                    ep->received[output] < kFlightBytes,
                "expected multiple send windows to drain after Finish");
        (server ? closeService : closeApp)(ep);
    }
    pump(600);
    require(! fixture.wire_pauses[server] && kcpSessionCloseConfirmed(sender) &&
                ep->received_at_finish[output] == ep->sent[output] &&
                (output ? ep->app_finishes : ep->service_finishes) == 1,
            "a paused reader lost admitted bytes or prevented ordered CLOSE confirmation");
    teardown();
}

static void caseCarrierLossDuringClose(bool server)
{
    testCaseSet("a carrier can end during CLOSE while the local reader is paused");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    applicationReadPressure(ep, server, true);
    fixture.finish_carrier_on_close = true;
    (server ? closeService : closeApp)(ep);
    dispatchTurns();
    kcp_session_t *sender = server ? ep->server_session : ep->client_session;
    require(! fixture.finish_carrier_on_close && ! lineIsAlive(server ? fixture.carrier : ep->transport) &&
                ! kcpSessionIsAlive(sender) && ! kcpSessionCloseConfirmed(sender) &&
                ! (server ? ep->service_finishes : ep->app_finishes),
            "carrier loss during drain confirmed CLOSE or reflected Finish");
    teardown();
}

static void caseTransferClose(bool fec, unsigned direction, unsigned loss)
{
    testCaseSet(loss == 1 ? "lost CLOSE" : loss == 2 ? "lost CLOSE ACK" : direction ? "service close" : "upload close");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 4000, 1500);
    fixture.drop_close     = loss == 1;
    fixture.drop_close_ack = loss == 2;
    endpoint_t *ep         = openApp();
    established(ep);
    require(ep->establishments == 1, "transport Est was fabricated or withheld until service Est");
    require(kcpSessionSettings(ep->client_session)->close_ms == 3000 &&
                kcpSessionSettings(ep->server_session)->close_ms == 3000,
            "asymmetric close settings did not negotiate minimum");
    sendBytes(ep, direction, 512 * 1024);

    if (direction)
        closeService(ep);
    else
        closeApp(ep);
    require(ep->transport && lineIsAlive(ep->transport), "application Finish prematurely destroyed its transport");
    pump(1800);
    require(ep->received[direction] == 512 * 1024, "close lost accepted application bytes");
    require((direction ? ep->app_finishes : ep->service_finishes) == 1,
            "peer did not finish exactly once after payload");
    require(ep->received_at_finish[direction] == 512 * 1024, "peer Finish overtook accepted application bytes");
    kcp_session_t *sender = direction ? ep->server_session : ep->client_session;
    require(kcpSessionCloseConfirmed(sender), "CLOSE was not confirmed by KCP acknowledgement");
    require(kcpSessionIsAlive(sender), "confirmed sender did not retain an ACK-capable session");
    if (loss == 1)
        require(fixture.dropped_close && fixture.saw_repeated_close,
                "selected CLOSE was not actually dropped and retransmitted");
    if (loss == 2)
        require(fixture.dropped_close_ack && fixture.saw_repeated_close,
                "selected CLOSE ACK loss did not cause a repeated CLOSE");
    uint64_t retention = kcpSessionRetentionDeadline(sender);
    if (fixture.saved_close)
    {
        deliver((packet_t) {copyPacket(fixture.saved_close), ep, direction});
        pump(10);
        require((direction ? ep->app_finishes : ep->service_finishes) == 1, "duplicate CLOSE emitted another Finish");
        require(kcpSessionRetentionDeadline(sender) == retention, "duplicate CLOSE extended fixed retention");
    }
    pump(5000);
    require(! kcpSessionIsAlive(ep->client_session) && ! kcpSessionIsAlive(ep->server_session),
            "graceful close exceeded its bounded retention");
    teardown();
}
static void caseAsymmetricMtu(bool fec, unsigned direction, bool larger_client)
{
    testCaseSet(direction ? "download with independent send MTUs" : "upload with independent send MTUs");
    fixture_t fixture;
    setupWithMtus(&fixture, fec, 3000, 3000, larger_client ? 1500 : 1200, larger_client ? 1200 : 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, direction, 512 * 1024);
    if (direction)
        closeService(ep);
    else
        closeApp(ep);
    pump(1800);
    require(ep->received[direction] == 512 * 1024,
            "receiver dropped valid peer packets because its own send MTU was smaller");
    require((direction ? ep->app_finishes : ep->service_finishes) == 1,
            "asymmetric MTUs did not finish the peer exactly once after all data");
    kcp_session_t *sender = direction ? ep->server_session : ep->client_session;
    require(kcpSessionCloseConfirmed(sender), "asymmetric MTUs prevented confirmed close");
    if (fixture.send_mtu[direction] > fixture.send_mtu[1 - direction])
        require(fixture.largest_packet[direction] > fixture.send_mtu[1 - direction],
                "asymmetric fixture never sent a packet larger than the receiver's send MTU");
    teardown();
}

static input_result_t retainPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *payload = inputTake(input);
    require((t == active->source && byApp(line)) || (t == active->service && byService(line)),
            "retained payload reached an unexpected fixture endpoint");
    require(bufferqueueTryPushBack(active->retained_payload, &payload),
            "small KCP records exhausted the TCP adapter's retained allocation budget");
    return kInputReady;
}

static void caseRetainedReceive(bool fec, unsigned direction)
{
    testCaseSet(direction ? "retained download records fit the TCP adapter budget"
                          : "retained upload records fit the TCP adapter budget");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 3000, 1500);
    /* Match the TCP adapter's byte and allocation-charge ceiling. Hold the
     * received records until CLOSE, as a blocked socket can do while KCP drains. */
    buffer_budget_t budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {16U * 1024 * 1024, 16U * 1024 * 1024});
    buffer_queue_t retained = bufferqueueCreate(16);
    require(bufferqueueTryAttachBudget(&retained, &budget), "empty receive queue rejected its budget");
    fixture.retained_payload    = &retained;
    fixture.source->fnPayloadD  = retainPayload;
    fixture.service->fnPayloadU = retainPayload;
    endpoint_t *ep              = openApp();
    established(ep);
    sendBytes(ep, direction, 512U * 1024);
    if (direction)
        closeService(ep);
    else
        closeApp(ep);
    pump(1800);
    require(bufferqueueGetLength(&retained) == 512U * 1024,
            "graceful close lost data retained behind a blocked receiver");
    require((direction ? ep->app_finishes : ep->service_finishes) == 1,
            "retained receive did not finish exactly once after all data");
    require(kcpSessionCloseConfirmed(direction ? ep->server_session : ep->client_session),
            "retained receive did not acknowledge CLOSE");
    line_t *receiver = direction ? ep->app : ep->service;
    sbuf_t *payload;
    while ((payload = bufferqueuePopFront(&retained)) != NULL)
        checkPayload(ep, direction, receiver, payload);
    require(ep->received[direction] == 512U * 1024, "retained receive lost exact ordered payload bytes");
    bufferqueueDestroy(&retained);
    bufferbudgetAssertEmpty(&budget);
    teardown();
}
static void caseLargeFlight(bool fec, bool direct)
{
    testCaseSet(direct ? "direct 3 MiB flight serializes nested ACKs within input admission"
                       : "accepted 3 MiB payload survives immediate owner Finish");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 3000, 1500);
    fixture.direct = direct;
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 3 * 1024 * 1024);
    closeApp(ep);
    require(lineIsAlive(ep->transport), "normal KCP flight expansion imposed a second application admission cap");
    pump(1800);
    require(ep->received[0] == 3 * 1024 * 1024 && ep->service_finishes == 1 &&
                kcpSessionCloseConfirmed(ep->client_session),
            "large accepted flight lost data or reliable close");
    teardown();
}
static void caseZeroWindowReopen(bool fec)
{
    testCaseSet("accumulated zero-window input drains after reopening with application attached");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    kcpSessionControlBlock(ep->client_session)->rmt_wnd = 0;
    for (unsigned i = 0; i < 64; ++i)
        sendBytes(ep, 0, 65536);
    /* One complete input reached KCP. WW retains the next 63 writes
     * behind the local send gate until ACK progress clears pressure. */
    require(lineIsAlive(ep->app) && ep->received[0] == 0 && ep->pauses[0] == 1 &&
                ikcp_waitsnd(kcpSessionControlBlock(ep->client_session)) >= 40 &&
                lineQueuedPayloadCount(ep->app, true) == 63 && lineQueuedCost(ep->app, true).bytes == 63U * 65536 &&
                lineInputCost(ep->app, true).charge == lineQueuedCost(ep->app, true).charge,
            "zero-window input was dropped or admitted out of order");
    clock_us += 10000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, clock_us / 1000);
    require(ep->received[0] == 0, "zero-window KCP generated application output");
    kcpSessionControlBlock(ep->client_session)->rmt_wnd = 8192;
    // Each pending write can require another ACK turn before the next.
    for (unsigned i = 0; i < 200 && ep->resumes[0] == 0; ++i)
        pump(10);
    require(lineIsAlive(ep->app) && ep->received[0] == 4 * 1024 * 1024 && ep->pauses[0] == 1 && ep->resumes[0] == 1 &&
                lineInputCost(ep->app, true).charge == 0,
            "reopened window did not drain every accepted callback and release pressure");
    closeApp(ep);
    pump(100);
    require(kcpSessionCloseConfirmed(ep->client_session) && ep->service_finishes == 1,
            "reopened-window transfer did not complete reliable CLOSE");
    teardown();
}
static void tickSender(void *user)
{
    kcpSessionTick(user, clock_us / 1000);
}

static void parkLastWrite(endpoint_t *ep, unsigned side)
{
    // Both writes are in flight before pressure reaches the source.
    wloopEnterOperation();
    sendBytes(ep, side, 70001);
    sendBytes(ep, side, 37);
    require(! ep->pauses[side], "KCP pressure interrupted the application burst");
    wloopLeaveOperation(getWorkerLoop(0));
    require(ep->pauses[side] == 1 && tunnelReceiverPayloadPending(
                                         side ? active->server : active->client, side ? ep->service : ep->app, ! side),
            "expected the last upload to wait for KCP ACKs");
}

static void caseReplyBehindFinish(bool fec, unsigned side, bool reply)
{
    testCaseSet(reply ? "obsolete KCP reply leaves ACKs available" : "KCP upload without reverse traffic");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 3000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    if (reply)
        sendBytes(ep, ! side, 47);
    parkLastWrite(ep, side);
    (side ? closeService : closeApp)(ep);
    pump(500);
    require(ep->received[! side] == 0 && ep->resumes[side] == 0, "KCP called the departed reader");
    require(ep->received_at_finish[side] == 70038 && (side ? ep->app_finishes : ep->service_finishes) == 1 &&
                kcpSessionCloseConfirmed(side ? ep->server_session : ep->client_session),
            "KCP failed to drain the final upload and acknowledge CLOSE");
    teardown();
}

static void casePeerCloseBehindSendGate(bool fec, unsigned side, bool local_finish)
{
    testCaseSet("KCP peer CLOSE reaches a gated writer before its ACKs");
    fixture_t fixture;
    setup(&fixture, fec, 3000, 3000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    kcp_session_t *sender      = side ? ep->server_session : ep->client_session;
    kcp_session_t *peer        = side ? ep->client_session : ep->server_session;
    line_t        *application = side ? ep->service : ep->app;
    parkLastWrite(ep, side);
    const ikcpcb  *control   = kcpSessionControlBlock(sender);
    const uint32_t first_end = control->snd_una + ikcp_waitsnd(control);
    if (local_finish)
        (side ? closeService : closeApp)(ep);
    (side ? closeApp : closeService)(ep);
    pump(500);
    require(! lineIsAlive(application) && ! application->aborting && kcpSessionCloseConfirmed(peer) &&
                (side ? ep->service_finishes : ep->app_finishes) == (local_finish ? 0U : 1U),
            "peer CLOSE stranded a blocked application");
    // The local Finish owes both its last 37-byte DATA record and its own CLOSE.
    if (local_finish)
        require(kcpSessionCloseConfirmed(sender) && control->snd_una == first_end + 2,
                "peer CLOSE overtook the final local DATA or CLOSE");
    teardown();
}

static void casePausedReply(unsigned side, bool close_paused)
{
    testCaseSet(close_paused ? "KCP reader departs with a held reply" : "KCP holds a live reader's reply until Resume");
    fixture_t fixture;
    setup(&fixture, false, 3000, 3000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    pump(50);
    // Send two packets before Pause. Delivering the missing first packet
    // releases both records together. Neither has crossed to WW yet.
    for (unsigned i = 0; i < 2; ++i)
    {
        sendBytes(ep, ! side, i ? 47 : 1);
        clock_us += 10000;
        wloopUpdateTime(getWorkerLoop(0));
        wloopInvokeNormalCallback(getWorkerLoop(0), tickSender, side ? ep->client_session : ep->server_session);
        dispatchTurns();
    }
    require(fixture.count_packets == 2, "expected two reverse datagrams");
    applicationReadPressure(ep, side, true);
    parkLastWrite(ep, side);
    fixture.reverse = true;
    flushWire();
    fixture.reverse = false;
    pump(500);
    kcp_session_t *sender = side ? ep->server_session : ep->client_session;
    require(fixture.reversed && ! ep->received[! side] && ikcp_peeksize(kcpSessionControlBlock(sender)) == 2 &&
                ! fixture.wire_pauses[side],
            "KCP skipped the first held reply or paused UDP ingress");
    require(ep->received[side] == 70038 && ep->resumes[side] == 1 && ! kcpSessionIsPressured(sender),
            "a live, blocked reader stopped ACKs needed to deliver the final reverse write");
    if (! close_paused)
    {
        applicationReadPressure(ep, side, false);
        pump(500);
        require(ep->received[! side] == 48, "KCP discarded a live reader's reply");
    }
    (side ? closeService : closeApp)(ep);
    pump(500);
    require(ep->received[! side] == (close_paused ? 0U : 48U) && ep->received_at_finish[side] == 70038 &&
                kcpSessionCloseConfirmed(sender),
            "held reply delayed the final KCP write or crossed Finish");
    teardown();
}

static void caseLinkedSendDeadline(void)
{
    testCaseSet("KCP timer follows the attached application deadline until the session takes over");
    enum
    {
        kEarlyTick,
        kExpiredTick,
        kDetachedTick
    };
    const uint32_t previous = GSTATE.line_close_timeout_ms;
    for (unsigned side = 0; side < 2; ++side)
    {
        for (unsigned mode = kEarlyTick; mode <= kDetachedTick; ++mode)
        {
            fixture_t fixture;
            setup(&fixture, false, 1000, 1000, 1500);
            endpoint_t *ep = openApp();
            established(ep);
            endpoint_t *sibling = NULL;
            if (side && mode == kExpiredTick)
            {
                sibling = openApp();
                established(sibling);
            }
            line_t        *app           = side ? ep->service : ep->app;
            kcp_session_t *sender        = side ? ep->server_session : ep->client_session;
            ikcpcb        *kcp           = kcpSessionControlBlock(sender);
            kcp->rmt_wnd                 = 0;
            const bool detached          = mode == kDetachedTick;
            GSTATE.line_close_timeout_ms = 25;
            wloopEnterOperation();
            sendBytes(ep, side, 65536);
            if (! detached)
                sendBytes(ep, side, 1); // Hold Finish behind the local send gate.
            (side ? closeService : closeApp)(ep);
            wloopLeaveOperation(getWorkerLoop(0));
            GSTATE.line_close_timeout_ms = previous;
            require(detached ? ! lineIsAlive(app) : lineIsAlive(app) && lineQueuedPayloadCount(app, ! side) == 1,
                    "KCP did not preserve the requested Finish order");

            const unsigned emitted = fixture.emitted[side];
            kcp->rmt_wnd           = 8192;
            clock_us += mode == kEarlyTick ? 24000U : 25000U;
            wloopUpdateTime(getWorkerLoop(0));
            // Run just the sender timer, before the closing table sweep.
            wloopInvokeNormalCallback(getWorkerLoop(0), tickSender, sender);
            if (mode == kExpiredTick)
                require(fixture.emitted[side] == emitted && ! kcpSessionIsAlive(sender) && app->aborting,
                        "KCP resumed an expired linked upload");
            else
                require(fixture.emitted[side] > emitted && kcpSessionIsAlive(sender),
                        "KCP stopped a timely upload or an independent drain");
            if (sibling)
            {
                sendBytes(sibling, 1, 37);
                pump(100);
                require(sibling->received[1] == 37, "service expiry interrupted a sibling on its shared carrier");
            }
            teardown();
        }
    }
}

static void caseHandshakeLoss(bool fec, unsigned kind, bool direct)
{
    testCaseSet("handshake packet loss and duplicate confirmation");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    fixture.drop_kind      = kind;
    fixture.drop_direction = kind == kKcpHello || kind == kKcpConfirm ? 0 : 1;
    fixture.drop_remaining = 1;
    fixture.direct         = direct;
    fixture.reverse        = ! direct;
    endpoint_t *ep         = openApp();
    sendBytes(ep, 0, 65001);
    established(ep);
    pump(400);
    require(fixture.dropped == 1 && fixture.service_inits == 1,
            "handshake retry did not initialize exactly one service");
    require(ep->received[0] == 65001, "pre-handshake accepted payload did not drain");
    require(fixture.saved_confirm != NULL, "fixture failed to capture CONFIRM");
    deliver((packet_t) {copyPacket(fixture.saved_confirm), ep, 0});
    pump(20);
    require(fixture.service_inits == 1, "duplicate CONFIRM recreated a service");
    teardown();
}
static void caseFinishBeforeReady(bool fec)
{
    testCaseSet("Finish before READY uses original deadline");
    fixture_t fixture;
    setup(&fixture, fec, 600, 300, 1500);
    fixture.drop_kind      = kKcpReady;
    fixture.drop_direction = 1;
    fixture.drop_remaining = 1;
    endpoint_t *ep         = openApp();
    sendBytes(ep, 0, 65001);
    closeApp(ep);
    uint64_t deadline = kcpSessionSendDeadline(ep->client_session);
    pump(260);
    require(kcpSessionSendDeadline(ep->client_session) <= deadline, "negotiation restarted close deadline");
    pump(1200);
    require(ep->app_finishes == 0, "finished application was resurrected");
    require(! kcpSessionIsAlive(ep->client_session), "pre-READY Finish exceeded fixed close/retention budget");
    teardown();
}
static void caseEarlyOutput(bool fec)
{
    testCaseSet("direct READY and service Init reentry");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    fixture.direct               = true;
    fixture.early_service_output = true;
    fixture.early_service_finish = true;
    endpoint_t *ep               = openApp();
    pump(2000);
    require(fixture.service_inits == 1, "early Init output created a duplicate service");
    require(ep->received[1] == 130001 && ep->app_finishes == 1,
            "Init output/Finish lost bytes or reached an uninitialized application");
    teardown();
}
static bool refuse_ready;

sbuf_t *__real_kcpControlCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                                const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings);
sbuf_t *__wrap_kcpControlCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                                const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings);
sbuf_t *__wrap_kcpControlCreate(buffer_pool_t *pool, uint8_t kind, const uint8_t client[kKcpNonceSize],
                                const uint8_t server[kKcpNonceSize], const kcp_settings_t *settings)
{
    if (kind == kKcpReady && refuse_ready)
    {
        refuse_ready = false;
        return NULL;
    }
    return __real_kcpControlCreate(pool, kind, client, server, settings);
}

static void caseReadyAdmission(bool fec, unsigned mode)
{
    testCaseSet(mode == 0   ? "READY constructor refusal"
                : mode == 1 ? "READY carrier admission refusal"
                            : "busy carrier admits READY before starting independent service");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    flushWire();
    flushWire();
    require(fixture.saved_confirm && ! fixture.service_inits, "fixture missed the pending CONFIRM");
    line_t *carrier = fixture.carrier;
    if (mode == 0)
        refuse_ready = true;
    else
    {
        twfParkPayload(&fixture.write_gate, fixture.wire, carrier, false);
        if (mode == 1)
        {
            // READY is a wire Payload even though it controls the handshake.
            // Neither filler reaches the wire when READY fails admission.
            sbuf_t *sample = sbufCreateWithPadding(1, 32);
            sbufAppendBytesInPlace(sample, "x", 1);
            const size_t sample_charge = sbufGetQueueCharge(sample);
            require(tunnelSubmitPayload(fixture.server, carrier, false, sample, NULL, NULL) == kTunnelPayloadQueued,
                    "carrier refused the first blocked packet");
            const size_t used   = lineQueuedCost(carrier, false).charge;
            const size_t record = tunnelQueuedEventSize();
            require(used == sample_charge + record, "blocked UDP payload has an unexpected dispatch charge");
            sbuf_t      *filler = sbufCreateWithPadding(kLinePayloadLimit - used - record - sizeof(sbuf_t) -
                                                       kSbufAllocationAlignment - 32 - kCpuLineCacheSize,
                                                   32);
            sbufAppendBytesInPlace(filler, "x", 1);
            require(tunnelSubmitPayload(fixture.server, carrier, false, filler, NULL, NULL) == kTunnelPayloadQueued &&
                        kLinePayloadLimit - lineQueuedCost(carrier, false).charge < record,
                    "carrier lacked the intended charge boundary");
        }
        else
            fixture.early_service_output = true;
    }
    flushWire();
    if (mode < 2)
        require(! refuse_ready && ! lineIsAlive(carrier) && carrier->aborting && ! fixture.service_inits &&
                    ! lineQueuedCost(carrier, false).charge && ! ep->service,
                "missing READY still opened a service or leaked carrier work");
    else
    {
        require(fixture.service_inits == 1 && lineIsAlive(ep->service) && tunnelPayloadPending(carrier, false) &&
                    ! kcpSessionIsReady(ep->client_session) && ! ep->received[1],
                "service waited for wire delivery or overtook READY");
        twfReleasePayload(&fixture.write_gate);
        pump(500);
        require(kcpSessionIsReady(ep->client_session) && ep->received[1] == 130001 && fixture.service_inits == 1,
                "admitted READY or ordered startup bytes were lost");
    }
    teardown();
}

static void caseReadyAbort(bool fec)
{
    testCaseSet("READY output abort settles behind an admitted service Init");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    fixture.abort_on_ready = true;
    endpoint_t *ep         = openApp();
    pump(100);
    require(fixture.ready_aborted && fixture.service_inits == 1 && ep->service_aborts == 1 &&
                ! lineIsAlive(ep->service),
            "READY abort did not settle the earlier service Init once");
    require(! lineIsAlive(ep->transport) && ep->app_aborts == 1,
            "READY abort did not settle its client owned transport/application");
    teardown();
}
static void caseServiceInitBacklog(bool fec, bool lose_ready)
{
    testCaseSet(lose_ready ? "carrier loss before READY keeps the original client deadline"
                           : "READY and service Init survive a backlogged carrier");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    fixture.backlog_service_init = true;
    fixture.drop_kind            = kKcpReady;
    fixture.drop_direction       = 1;
    fixture.drop_remaining       = lose_ready;
    endpoint_t *ep               = openApp();
    flushWire();
    flushWire();
    require(! fixture.backlog_service_init && wloopDeferPending(&getWorker(0)->dispatch.wake) && ep->service &&
                fixture.service_inits == 1,
            "unrelated transport feedback stalled service startup");
    dispatchTurns();
    require(fixture.service_inits == 1 && ep->service_finishes == 0 && lineIsAlive(ep->service) &&
                ep->establishments == 1 && lineIsAlive(fixture.carrier),
            "backlogged startup repeated Est or failed to open the service");
    if (lose_ready)
    {
        /* Server-side carrier loss cannot notify the client over UDP. */
        require(fixture.dropped == 1, "fixture did not drop READY");
        tunnelCloseFrom(fixture.wire, fixture.carrier);
        require(! lineIsAlive(ep->service) && ep->service_aborts == 1, "lost carrier retained its service");
        advance(1999);
        require(lineIsAlive(ep->app) && ! kcpSessionIsReady(ep->client_session),
                "lost READY fabricated a handshake or shortened the receive deadline");
        advance(1);
        require(ep->app_aborts == 1 && ! lineIsAlive(ep->app) && ! lineIsAlive(ep->transport),
                "client survived its original receive deadline after carrier loss");
    }
    else
    {
        flushWire();
        require(kcpSessionIsReady(ep->client_session), "backlogged service startup lost READY");
    }
    teardown();
}
static void flushDirection(unsigned direction);
static void flushAckOnly(unsigned direction);
static void caseSimultaneous(bool fec, bool peer_first)
{
    testCaseSet(peer_first ? "peer close drains accepted local output"
                           : "simultaneous close preserves both send obligations");
    fixture_t fixture;
    setup(&fixture, fec, 2000, 2000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 180001);
    sendBytes(ep, 1, 260001);
    closeApp(ep);
    if (! peer_first)
        closeService(ep);
    if (! peer_first)
    {
        clock_us += 10000;
        wloopUpdateTime(getWorkerLoop(0));
        kcpSessionTick(ep->client_session, clock_us / 1000);
        kcpSessionTick(ep->server_session, clock_us / 1000);
        flushDirection(0);
        flushAckOnly(1);
        flushDirection(0);

        for (unsigned round = 0; round < 3 && ! fixture.close_ack_before_other; ++round)
        {
            clock_us += 10000;
            wloopUpdateTime(getWorkerLoop(0));
            kcpSessionTick(ep->client_session, clock_us / 1000);
            flushDirection(0);
            flushAckOnly(1);
            flushDirection(0);
        }
        require(fixture.close_ack_before_other && ikcp_waitsnd(kcpSessionControlBlock(ep->server_session)) > 0,
                "simultaneous fixture did not ACK one CLOSE before the other could be emitted");
    }
    pump(1500);
    require(ep->received[0] == (peer_first ? 180001U : 0U) && ep->received[1] == 0,
            "concurrent close delivered into a retired application or abandoned live-service input");
    require(kcpSessionCloseConfirmed(ep->client_session), "client CLOSE not confirmed during concurrent drain");
    if (! peer_first)
        require(kcpSessionCloseConfirmed(ep->server_session), "server CLOSE not confirmed during concurrent drain");
    require(ep->service_finishes == (peer_first ? 1U : 0U),
            "service retirement count changed during simultaneous close");
    teardown();
}
static void caseDeadline(bool fec)
{
    testCaseSet("absolute equality deadline and late ACK");
    fixture_t fixture;
    setup(&fixture, fec, 300, 300, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 70001);
    closeApp(ep);
    const uint64_t deadline = kcpSessionSendDeadline(ep->client_session);
    /* Do not deliver queued traffic: receive progress cannot manufacture confirmation. */
    clock_us = deadline * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, deadline);
    require(! kcpSessionCloseConfirmed(ep->client_session), "equality deadline falsely confirmed a close");
    require(! kcpSessionIsAlive(ep->client_session), "send-only obligation survived exact deadline");
    flushWire();
    pump(400);
    require(! kcpSessionCloseConfirmed(ep->client_session), "late ACK rewrote terminal unconfirmed outcome");
    teardown();
}
static void caseReconnect(bool fec)
{
    testCaseSet("same carrier reconnect, retired replay and fresh confirmation");
    fixture_t fixture;
    setup(&fixture, fec, 600, 600, 1500);
    endpoint_t *old = openApp();
    established(old);
    sendBytes(old, 0, 70001);
    closeApp(old);
    pump(300);
    require(kcpSessionIsAlive(old->server_session), "old responder disappeared before its promised retention");
    line_t     *carrier = fixture.carrier;
    endpoint_t *fresh   = openApp();
    established(fresh);
    require(fixture.carrier == carrier && fresh->service != old->service,
            "reconnect failed to retain carrier and distinct services");
    sendBytes(fresh, 0, 70001);
    pump(100);
    require(fresh->received[0] == 70001, "fresh session stalled while old responder lingered");
    sbuf_t *replays[] = {fixture.saved_close, fixture.saved_data, fixture.saved_hello, fixture.saved_confirm};
    for (unsigned pass = 0; pass < 2; ++pass)
    {
        for (unsigned i = 0; i < ARRAY_SIZE(replays); ++i)
            if (replays[i])
                deliver((packet_t) {copyPacket(replays[i]), old, 0});
        if (fixture.saved_ack)
            deliver((packet_t) {copyPacket(fixture.saved_ack), fresh, fixture.saved_ack_direction});
        if (fixture.saved_parity)
        {
            unsigned before = decoder_inputs;
            deliver((packet_t) {copyPacket(fixture.saved_parity), old, 0});
            if (pass)
                require(decoder_inputs == before, "retired parity reached an unrelated live FEC decoder");
        }
        pump(pass ? 20 : 800);
        require(fixture.service_inits == 2 && lineIsAlive(fresh->service),
                "old wire traffic recreated or closed a new service");
        require(fresh->received[0] == 70001, "old payload contaminated the fresh session");
    }
    teardown();
}
static void caseOuterRejection(bool fec)
{
    testCaseSet("outer identity and malformed geometry are rejected before KCP/FEC");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 4097);
    pump(100);
    require(fixture.saved_data != NULL, "outer rejection fixture captured no real inner wire");
    size_t         bytes        = ep->received[0];
    unsigned       decoded      = decoder_inputs;
    const unsigned corrupt_at[] = {0, 4, 5, 6, 8, 24};
    for (unsigned i = 0; i < ARRAY_SIZE(corrupt_at); ++i)
    {
        sbuf_t *bad = copyPacket(fixture.saved_data);
        sbufGetMutablePtr(bad)[corrupt_at[i]] ^= corrupt_at[i] == 4 ? 0x80 : 1;
        deliver((packet_t) {bad, ep, 0});
    }
    sbuf_t *short_packet = copyPacket(fixture.saved_data);
    sbufSetLength(short_packet, 39);
    deliver((packet_t) {short_packet, ep, 0});
    require(decoder_inputs == decoded && ep->received[0] == bytes && fixture.service_inits == 1 &&
                lineIsAlive(ep->service),
            "invalid outer wire touched the decoder/application or session admission");
    teardown();
}
static void caseCapacity(void)
{
    testCaseSet("64-session admission and pending challenge bound");
    fixture_t fixture;
    setup(&fixture, false, 2000, 2000, 1500);
    for (unsigned i = 0; i < kKcpMaximumSessions; ++i)
    {
        endpoint_t *ep = openApp();
        established(ep);
    }
    endpoint_t *refused = openApp();
    pump(500);
    require(fixture.service_inits == kKcpMaximumSessions && refused->service == NULL,
            "carrier session cap did not refuse admission");
    require(lineIsAlive(fixture.endpoints[0].service), "capacity refusal evicted an admitted session");
    closeApp(&fixture.endpoints[0]);
    pump(2300);
    endpoint_t *after = openApp();
    established(after);
    require(fixture.service_inits >= kKcpMaximumSessions + 1, "expired capacity did not permit fresh admission");
    teardown();
}
static void caseFailure(unsigned failure, bool server)
{
    testCaseSet(server ? "server establishment resource refusal" : "client initialization resource refusal");
    fixture_t fixture;
    setup(&fixture, failure != 0, 1000, 1000, 1500);
    if (! server)
    {
        if (failure == 0)
            fail_timer = 1;
        else if (failure == 1)
            fail_encoder = 1;
        else
            fail_decoder = 1;
    }
    endpoint_t *ep = openApp();
    if (server)
    {
        flushWire();
        flushWire(); /* HELLO then CHALLENGE; CONFIRM remains queued. */
        if (failure == 0)
            fail_timer = 1;
        else if (failure == 1)
            fail_encoder = 1;
        else
            fail_decoder = 1;
        flushWire();
    }
    pump(50);
    if (! server)
        require(ep->app_finishes == 1, "client initialization refusal did not settle borrowed app exactly once");
    else
        require(fixture.service_inits == 0, "server failure initialized service before resources were admitted");
    teardown();
}
static void casePressure(bool server, bool close_on_pause)
{
    testCaseSet("complete input admission precedes pressure and reentrant Finish");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.close_on_pressure = close_on_pause;
    sendBytes(ep, server ? 1 : 0, 70001);
    require(ep->pauses[server ? 1 : 0] == 1, "KCP queue did not publish its independent pressure hold");
    kcp_session_t *session = server ? ep->server_session : ep->client_session;
    require(ikcp_waitsnd(kcpSessionControlBlock(session)) >= 40, "pressure preceded admission of the entire input");
    if (! close_on_pause)
    {
        sendBytes(ep, server ? 1 : 0, 37);
        require(tunnelReceiverPayloadPending(
                    server ? fixture.server : fixture.client, server ? ep->service : ep->app, ! server),
                "an in-flight write bypassed local send pressure");
    }
    pump(500);
    require(ep->received[server ? 1 : 0] == (close_on_pause ? 70001U : 70038U),
            "pressure or reentrant close dropped admitted input");
    if (! close_on_pause)
        require(ep->resumes[server ? 1 : 0] == 1, "ACK-only progress did not release local pressure");
    teardown();
}

static void carrierPressure(endpoint_t *ep, bool server, bool paused)
{
    if (server)
    {
        if (paused)
            tunnelHoldPressure(active->wire, active->carrier, false);
        else
            tunnelReleaseDownstreamInput(active->wire, active->carrier);
    }
    else if (paused)
        tunnelHoldPressure(active->wire, ep->transport, true);
    else
        tunnelReleaseUpstreamInput(active->wire, ep->transport);
}

static void caseCombinedPressure(bool server)
{
    for (unsigned carrier_first = 0; carrier_first < 2; ++carrier_first)
        for (unsigned carrier_clears_first = 0; carrier_clears_first < 2; ++carrier_clears_first)
        {
            char name[128];
            snprintf(name,
                     sizeof(name),
                     "%s combined pressure: %s acquires first, %s clears first",
                     server ? "server" : "client",
                     carrier_first ? "carrier" : "KCP",
                     carrier_clears_first ? "carrier" : "KCP");
            testCaseSet(name);
            fixture_t fixture;
            setup(&fixture, false, 1000, 1000, 1500);
            endpoint_t *ep = openApp();
            established(ep);
            const unsigned direction = server ? 1 : 0;
            kcp_session_t *session   = server ? ep->server_session : ep->client_session;
            fixture.drop_kind        = kKcpWirePacket;
            fixture.drop_direction   = direction;
            fixture.drop_remaining   = 1;
            if (carrier_first)
                carrierPressure(ep, server, true);
            sendBytes(ep, direction, 70001);
            require(ikcp_waitsnd(kcpSessionControlBlock(session)) > 2,
                    "combined-pressure input did not fill KCP backlog");
            if (! carrier_first)
                carrierPressure(ep, server, true);
            require(ep->pauses[direction] == 1 && ep->resumes[direction] == 0 && ep->paused[direction],
                    "overlapping holds did not preserve one application Pause");
            if (carrier_clears_first)
            {
                carrierPressure(ep, server, false);
                require(ep->resumes[direction] == 0 && ep->paused[direction],
                        "carrier Resume released the application while KCP backlog remained high");
            }
            pump(500);
            require(fixture.dropped == 1 && ep->received[direction] == 70001 &&
                        ikcp_waitsnd(kcpSessionControlBlock(session)) < 2,
                    "combined pressure stopped retransmission, payload delivery or ACK progress");
            if (! carrier_clears_first)
            {
                require(ep->resumes[direction] == 0 && ep->paused[direction],
                        "ACK-only progress released the application while the carrier remained paused");
                carrierPressure(ep, server, false);
            }
            require(ep->resumes[direction] == 1 && ! ep->paused[direction],
                    "clearing both pressure holds did not resume the application once");
            require(lineIsAlive(ep->app) && lineIsAlive(ep->service), "combined pressure closed a live session");
            teardown();
        }
}

static void caseCombinedPressureResumeFinish(bool server)
{
    testCaseSet(server ? "combined server Resume synchronously finishes service"
                       : "combined client Resume synchronously finishes application");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    const unsigned direction = server ? 1 : 0;
    sendBytes(ep, direction, 70001);
    carrierPressure(ep, server, true);
    pump(500);
    require(ep->received[direction] == 70001 && ep->resumes[direction] == 0,
            "combined Resume/Finish fixture lost data or released the carrier hold early");
    if (server)
        fixture.service_pressure_action = kServicePressureFinishOnResume;
    else
        fixture.close_on_resume = true;
    carrierPressure(ep, server, false);
    line_t *line = server ? ep->service : ep->app;
    require(ep->resumes[direction] == 1 && ! lineIsAlive(line),
            "combined Resume did not safely finish its application line");
    requireStateZero(line, server ? fixture.server : fixture.client);
    pump(100);
    require(server ? ep->service_finishes == 0 && ep->app_finishes == 1
                   : ep->app_finishes == 0 && ep->service_finishes == 1,
            "combined Resume/Finish reflected Finish or failed to close the peer");
    teardown();
}

static void releaseDuringCarrierBatch(void *context)
{
    endpoint_t *ep = context;
    for (unsigned side = 0; side < 2; ++side)
    {
        carrierPressure(ep, side != 0, false);
        sendBytes(ep, side, 70001);
        require(ep->resumes[side] == 0, "carrier Resume interrupted the worker callback");
    }
}

static void casePressureDuringCarrierBatch(void)
{
    testCaseSet("a new KCP hold in the same worker callback prevents a transient Resume");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    carrierPressure(ep, false, true);
    carrierPressure(ep, true, true);
    wloop_deferred_t wake = {0};
    require(wloopDefer(getWorkerLoop(0), &wake, releaseDuringCarrierBatch, ep), "could not submit carrier batch");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(! wloopDeferPending(&wake) && ep->resumes[0] == 0 && ep->resumes[1] == 0 && ep->pauses[0] == 1 &&
                ep->pauses[1] == 1 && ep->paused[0] && ep->paused[1],
            "a stale Resume escaped before the new KCP hold");
    pump(500);
    require(ep->resumes[0] == 1 && ep->resumes[1] == 1 && ep->received[0] == 70001 && ep->received[1] == 70001,
            "ACKs failed to release both independent holds");
    teardown();
}

static void caseSharedCarrierPressure(void)
{
    testCaseSet("shared server carrier preserves each session's independent KCP hold");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *busy = openApp();
    established(busy);
    endpoint_t *idle = openApp();
    established(idle);
    sendBytes(busy, 1, 70001);
    carrierPressure(busy, true, true);
    require(busy->pauses[1] == 1 && idle->pauses[1] == 1, "shared carrier failed to hold both service readers");
    twfExerciseLinkedRelease(fixture.wire, fixture.carrier, false);
    require(busy->resumes[1] == 0 && idle->resumes[1] == 1,
            "shared carrier Resume ignored a session's KCP hold or retained an idle sibling");
    pump(500);
    require(busy->received[1] == 70001 && busy->resumes[1] == 1 && idle->resumes[1] == 1,
            "per-session ACK progress failed to resume the busy reader independently");
    teardown();
}

static void caseSharedCarrierAdmission(void)
{
    testCaseSet("a new KCP service cannot consume an existing sibling's pressure change");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *first = openApp();
    established(first);
    endpoint_t *second = openApp();
    flushWire();
    flushWire();
    require(! second->service && fixture.count_packets, "expected the second CONFIRM");
    // The carrier level changes just before the new service samples it.
    // The first service has not had a turn to observe that change.
    wloopEnterOperation();
    carrierPressure(first, true, true);
    flushWire();
    wloopLeaveOperation(getWorkerLoop(0));
    require(second->service && first->paused[1] && second->paused[1],
            "service promotion hid shared pressure from a sibling");
    carrierPressure(first, true, false);
    require(! first->paused[1] && ! second->paused[1], "carrier release stranded one service");
    teardown();
}

static void caseSharedCarrierPressureReentry(void)
{
    testCaseSet("nested carrier Resume does not leave a sibling with stale Pause");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *first = openApp();
    established(first);
    endpoint_t *second = openApp();
    established(second);
    fixture.resume_during_pause = true;
    carrierPressure(first, true, true);
    require(! fixture.resume_during_pause && first->pauses[1] == 1 && second->pauses[1] == 1,
            "a later Resume overtook the already submitted sibling Pause");
    require(first->resumes[1] > 0 && second->resumes[1] > 0 && ! first->paused[1] && ! second->paused[1],
            "nested carrier Resume left an unpressured service reader paused");
    teardown();
}

static void caseSiblingPressureDuringRelay(void)
{
    testCaseSet("first service Pause submits sibling output behind the shared Pause");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *a = openApp();
    established(a);
    endpoint_t *b = openApp();
    established(b);
    fixture.service_pressure_action = kServicePressureFillSibling;
    carrierPressure(a, true, true);
    endpoint_t *busy = a->sent[1] ? a : b;
    endpoint_t *idle = busy == a ? b : a;
    require(kcpSessionIsPressured(busy->server_session) && busy->pauses[1] == 1 && idle->pauses[1] == 1,
            "local pressure acquired during carrier Pause suppressed a sibling's initial Pause");
    carrierPressure(a, true, false);
    require(busy->resumes[1] == 0 && idle->resumes[1] == 1, "carrier Resume ignored the sibling's KCP hold");
    pump(500);
    require(busy->received[1] == 70001 && busy->resumes[1] == 1, "ACK progress did not release the sibling");

    fixture.service_pressure_action = kServicePressureFinishCarrier;
    carrierPressure(a, true, true);
    require(a->pauses[1] == 2 && b->pauses[1] == 2 && a->service_aborts == 1 && b->service_aborts == 1 &&
                ! lineIsAlive(a->service) && ! lineIsAlive(b->service),
            "carrier loss during Pause failed to settle both admitted siblings");
    requireStateZero(a->service, fixture.server);
    requireStateZero(b->service, fixture.server);
    teardown();
}

static void caseAssociationReadiness(service_est_phase_t phase)
{
    testCaseSet(phase == kEstOnServicePayload ? "KCP service Est after payload maps once per association"
                : phase == kEstOnServiceInit  ? "KCP service Est during Init maps once"
                                              : "KCP service Est during deferred Pause maps once");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    fixture.service_est_phase = phase;
    fixture.repeat_est        = true;
    for (unsigned i = 0; i < 2; ++i)
    {
        endpoint_t *ep = openApp();
        require(ep->establishments == 1 && ep->service == NULL,
                "client did not map repeated and nested carrier Est once before protocol readiness");
        if (phase == kEstOnServicePause && i == 0)
            carrierPressure(ep, true, true);
        established(ep);
        if (phase == kEstOnServicePayload)
        {
            require(! ep->service_est_sent && fixture.carrier_est_relays == i,
                    "server fabricated Est before service payload");
            sendBytes(ep, 0, 31);
            pump(100);
            require(ep->received[0] == 31, "service bytes waited for Est");
        }
        require(ep->service_est_sent && fixture.carrier_est_relays == i + 1 &&
                    fixture.reverse_est_reentry_service == NULL,
                "service did not map repeated readiness exactly once to its carrier");
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        endpoint_t *ep = &fixture.endpoints[i];
        tunnelPrevDownstreamEst(fixture.wire, ep->transport);
        tunnelPrevDownstreamEst(fixture.service, ep->service);
        require(ep->establishments == 1 && fixture.carrier_est_relays == 2,
                "repeated readiness reached another association");
    }
    teardown();
}

static void caseServiceRetiredDuringInitReadiness(void)
{
    testCaseSet("KCP never synthesizes service readiness when Init closes");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    fixture.service_est_phase    = kEstManual;
    fixture.early_service_finish = true;
    endpoint_t *retired          = openApp();
    pump(100);
    require(retired->service != NULL && ! lineIsAlive(retired->service) && fixture.carrier_est_relays == 0,
            "retired service fabricated readiness after Init");

    fixture.early_service_finish = false;
    fixture.service_est_phase    = kEstOnServiceInit;
    endpoint_t *surviving        = openApp();
    established(surviving);
    tunnelPrevDownstreamEst(fixture.service, surviving->service);
    require(! retired->service_est_sent && surviving->service_est_sent && fixture.carrier_est_relays == 1,
            "readiness reentry reached a retired service or repeated its sibling's callback");
    teardown();
}

static void caseServerPressureReentry(bool fec, unsigned action)
{
    testCaseSet(action == kServicePressureFinishOnPause    ? "server Pause synchronously closes owned service"
                : action == kServicePressureFinishOnResume ? "server Resume synchronously closes owned service"
                                                           : "server Pause nested Payload preserves FIFO");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.service_pressure_action = action;
    const uint32_t initial_refs     = atomicLoadU32Relaxed(&ep->service->allocation_refs);
    sendBytes(ep, 1, 70001);
    dispatchTurns();
    require(ep->pauses[1] == 1, "server did not publish one local pressure Pause after admission");
    const bool finish_on_pause = action == kServicePressureFinishOnPause;
    require(fixture.nested_service_payload == ! finish_on_pause,
            "server Pause did not exercise the requested nested Payload or Finish");
    if (finish_on_pause)
    {
        require(! lineIsAlive(ep->service) && fixture.service_pressure_closes == 1,
                "Pause-triggered Finish returned before exact owned service destruction");
        requireStateZero(ep->service, fixture.server);
    }
    pump(500);
    require(ep->received[1] == 70001U + (finish_on_pause ? 0U : 4097U),
            "server pressure callback lost accepted bytes or reordered nested Payload");
    require(ep->pauses[1] == 1 && ep->resumes[1] == (finish_on_pause ? 0U : 1U),
            "server pressure was duplicated or ACK progress did not release it");
    if (action == kServicePressureNestedPayload)
    {
        require(lineIsAlive(ep->service) && atomicLoadU32Relaxed(&ep->service->allocation_refs) == initial_refs,
                "nested pressure Payload retired the service or leaked a line reference");
        closeService(ep);
    }
    else
        require(fixture.service_pressure_closes == 1, "pressure callback did not close exactly once");
    require(! lineIsAlive(ep->service), "pressure Finish kept the exact owned service alive");
    requireStateZero(ep->service, fixture.server);
    require(atomicLoadU32Relaxed(&ep->service->allocation_refs) == 1,
            "retired service retained a reference beyond the fixture inspection reference");
    pump(100);
    require(ep->service_finishes == 0 && ep->app_finishes == 1 && kcpSessionCloseConfirmed(ep->server_session),
            "pressure close reflected Finish or failed to deliver confirmed close to the peer");
    teardown();
}

static void flushDirection(unsigned direction)
{
    dispatchTurns();
    size_t    count = active->count_packets;
    packet_t *batch = memoryAllocate(count * sizeof(*batch) + 1);
    memcpy(batch, active->queue, count * sizeof(*batch));
    active->count_packets = 0;
    for (size_t i = 0; i < count; ++i)
    {
        if (batch[i].direction == direction)
            deliver(batch[i]);
        else
            active->queue[active->count_packets++] = batch[i];
    }
    memoryFree(batch);
}
static bool packetHasAck(sbuf_t *packet)
{
    kcp_wire_t wire;
    require(kcpWireDecode(sbufGetRawPtr(packet), sbufGetLength(packet), &wire), "ACK selector got invalid envelope");
    const uint8_t *inner  = wire.body;
    size_t         length = wire.body_len;
    if (wire.kind == kKcpWireFec)
    {
        if (length < 8 || inner[4] != 0xf1)
            return false;
        inner += 8;
        length -= 8;
    }
    else if (wire.kind != kKcpWirePacket)
        return false;
    while (length >= 24)
    {
        uint32_t size = 24U + le32(inner + 20);
        if (size > length)
            return false;
        if (inner[4] == 82)
            return true;
        inner += size;
        length -= size;
    }
    return false;
}
static void flushAckOnly(unsigned direction)
{
    dispatchTurns();
    size_t    count = active->count_packets;
    packet_t *batch = memoryAllocate(count * sizeof(*batch) + 1);
    memcpy(batch, active->queue, count * sizeof(*batch));
    active->count_packets = 0;
    for (size_t i = 0; i < count; ++i)
    {
        if (batch[i].direction == direction && packetHasAck(batch[i].buffer))
            deliver(batch[i]);
        else
            active->queue[active->count_packets++] = batch[i];
    }
    memoryFree(batch);
}
static void caseReceiveOnlyExpiry(bool fec)
{
    testCaseSet("receive-only expiry suppresses mixed PUSH while retaining duplicate CLOSE ACK");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    sendBytes(ep, 0, 70001);
    closeApp(ep);
    clock_us += 10000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, clock_us / 1000);
    require(kcpSessionControlBlock(ep->client_session)->nsnd_buf > 0,
            "expiry fixture did not transmit outstanding data");
    clock_us += 90000;
    wloopUpdateTime(getWorkerLoop(0));
    closeService(ep);
    kcpSessionTick(ep->server_session, clock_us / 1000);
    flushDirection(1);
    require(fixture.saved_close && fixture.close_direction == 1, "expiry fixture did not receive server CLOSE");
    uint64_t deadline  = kcpSessionSendDeadline(ep->client_session);
    uint64_t retention = kcpSessionRetentionDeadline(ep->client_session);
    require(retention > deadline, "peer CLOSE did not establish a later independent responder obligation");
    clock_us = deadline * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, deadline);
    require(kcpSessionIsAlive(ep->client_session) && ! kcpSessionCloseConfirmed(ep->client_session),
            "expired sender canceled peer ACK obligation or falsely confirmed");
    /* Pending unacknowledged PUSH segments are now due for retransmission.
     * Duplicate CLOSE creates an ACK in the same flush; filtering must keep it. */
    struct IKCPSEG *segment =
        iqueue_entry(kcpSessionControlBlock(ep->client_session)->snd_buf.next, struct IKCPSEG, node);
    /* Expiry Tick itself may have advanced retry bookkeeping while filtering its
     * output. Make the still-pending segment due for the following ACK flush. */
    segment->resendts     = (uint32_t) deadline;
    fixture.watch_expired = true;
    deliver((packet_t) {copyPacket(fixture.saved_close), ep, 1});
    require(fixture.expired_acks > 0 && fixture.expired_pushes == 0,
            "receive-only duplicate flush lost ACK or emitted expired PUSH");
    require(kcpSessionSendDeadline(ep->client_session) == deadline &&
                kcpSessionRetentionDeadline(ep->client_session) == retention,
            "duplicate input moved fixed close deadlines");
    clock_us = retention * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, retention);
    require(! kcpSessionIsAlive(ep->client_session), "receive-only responder survived exact retention deadline");
    teardown();
}
static void caseZeroWindow(bool fec)
{
    testCaseSet("zero remote window keeps unsent CLOSE unconfirmed and bounded");
    fixture_t fixture;
    setup(&fixture, fec, 300, 300, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    kcpSessionControlBlock(ep->client_session)->rmt_wnd = 0;
    closeApp(ep);
    uint64_t deadline = kcpSessionSendDeadline(ep->client_session);
    clock_us += 10000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, clock_us / 1000);
    require(! fixture.saved_close && ikcp_waitsnd(kcpSessionControlBlock(ep->client_session)) > 0 &&
                ! kcpSessionCloseConfirmed(ep->client_session),
            "zero-window flush counted as acknowledged CLOSE");
    clock_us = deadline * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    kcpSessionTick(ep->client_session, deadline);
    require(! kcpSessionIsAlive(ep->client_session) && ! kcpSessionCloseConfirmed(ep->client_session),
            "zero-window CLOSE exceeded its finite unconfirmed deadline");
    teardown();
}
static void caseShutdownDuringFinish(bool server)
{
    testCaseSet(server ? "shutdown request during service Finish" : "shutdown request during application Finish");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    fixture.direct = true;
    endpoint_t *ep = openApp();
    established(ep);
    // The initiator retires before WW forwards Finish. A coordinator can close
    // new-session admission at that point while this worker is still running.
    fixture.shutdown_on_cleanup = true;
    (server ? closeService : closeApp)(ep);
    require(! fixture.shutdown_on_cleanup && fixture.close_transmissions == 1 && fixture.close_seen[server] &&
                kcpSessionCloseConfirmed(server ? ep->server_session : ep->client_session) &&
                (server ? ep->app_finishes : ep->service_finishes) == 1 && ! ep->app_aborts && ! ep->service_aborts,
            "shutdown request interrupted an admitted KCP Finish before worker quiescence");

    endpoint_t *refused = openApp();
    require(! refused->transport && refused->app_finishes == 1, "shutdown request admitted a new KCP session");
    teardown();
}

static unsigned startRuntime(void)
{
    static char            log_off[]    = "OFF";
    ww_construction_data_t init         = {.workers_count = 1, .ram_profile = kRamProfileS2Memory, .mtu_size = 1500};
    init.internal_logger_data.log_level = log_off;
    init.core_logger_data.log_level     = log_off;
    init.network_logger_data.log_level  = log_off;
    init.dns_logger_data.log_level      = log_off;
    require(wwStartupSucceeded(createGlobalState(init)), "worker runtime construction failed");
    atomicStoreExplicit(&getWorkerLoop(0)->status, WLOOP_STATUS_RUNNING, memory_order_release);
    require(applicationShutdownCommitRuntime(), "runtime commit failed");
    return twfComponentTimers(getWorkerLoop(0));
}

static void stopPair(unsigned timers_at_start, bool worker_first)
{
    worker_t *worker = getWorker(0);
    require(workerInstallApplicationQuiesceRequest(worker) != kWorkerQuiesceRequestUnavailable,
            "worker quiescence request failed");
    if (! worker_first && ! active->nested_shutdown)
        requestPairShutdown();
    twfBeginWorkerQuiesce(worker);
    active->client->onWorkerQuiesce(active->client, 0);
    active->server->onWorkerQuiesce(active->server, 0);
    require(twfComponentTimers(worker->loop) == timers_at_start, "KCP timer survived worker quiescence");
    workerPerformQuiesce(worker);
    if (worker_first)
        requestPairShutdown();
    require(workerRequestDrain(worker), "worker drain refused");
    workerPerformDrain(worker);
    active->client->onWorkerStop(active->client, 0);
    active->server->onWorkerStop(active->server, 0);
}

static void finishRuntime(void)
{
    releaseFixture();
    require(workerRequestTeardown(getWorker(0)), "worker teardown refused");
    workerPerformTeardown(getWorker(0));
    destroyGlobalState();
}

typedef enum
{
    kHandshake,
    kSendDrain,
    kCloseWait,
    kAckRetention,
    kNestedRequest,
    kPendingFinish,
} shutdown_phase_t;

static void shutdownDuringSession(bool fec, shutdown_phase_t phase)
{
    const unsigned timers_at_start = startRuntime();
    fixture_t      fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    if (phase != kHandshake)
    {
        established(ep);
        if (phase == kSendDrain)
            sendBytes(ep, 0, 70001);
        if (phase == kPendingFinish)
            parkLastWrite(ep, 0);
        fixture.shutdown_on_emit = phase == kNestedRequest;
        closeApp(ep);
        if (phase == kCloseWait || phase == kNestedRequest)
        {
            clock_us += 10000;
            wloopUpdateTime(getWorkerLoop(0));
            kcpSessionTick(ep->client_session, clock_us / 1000);
        }
        if (phase == kAckRetention)
        {
            pump(100);
            require(kcpSessionCloseConfirmed(ep->client_session), "shutdown fixture never acknowledged CLOSE");
        }
        if (phase == kNestedRequest)
            require(fixture.nested_shutdown, "shutdown was not requested inside an output callback");
        if (phase == kPendingFinish)
            require(lineQueuedPayloadCount(ep->app, true) == 1, "Finish did not wait for the parked upload");
    }
    const size_t   packets  = fixture.count_packets;
    const unsigned finishes = ep->service_finishes;
    require(kcpSessionIsAlive(ep->client_session), "KCP session ended before shutdown");
    stopPair(timers_at_start, false);
    require(fixture.count_packets == packets && ep->service_finishes == finishes && ! ep->app_finishes &&
                ! ep->transport_finishes && ! fixture.carrier_finishes,
            "worker shutdown emitted KCP output or ordinary Finish");
    finishRuntime();
}

static void caseShutdownPhases(void)
{
    for (unsigned fec = 0; fec < 2; ++fec)
        for (shutdown_phase_t phase = kHandshake; phase <= kPendingFinish; ++phase)
        {
            testCaseSet("KCP shutdown during handshake, drain, CLOSE, retention, nested request or parked Finish");
            shutdownDuringSession(fec != 0, phase);
        }
}

static void caseClientLocalAbort(void)
{
    testCaseSet("client local abort closes the application before finishing its transport");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.require_dead_app = true;
    kcpSessionAbort(ep->client_session, kKcpProtocolFailure);
    require(! lineIsAlive(ep->app) && ! lineIsAlive(ep->transport),
            "client abort left a live application or transport");
    require(ep->app_aborts == 1 && ep->transport_finishes == 1, "client abort must settle each peer exactly once");
    teardown();
}
static void caseCarrierStopReentry(unsigned timers_at_start)
{
    testCaseSet("early worker quiescence withdraws the carrier before service Abort");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.require_dead_carrier = true;
    stopPair(timers_at_start, true);
    require(! lineIsAlive(fixture.carrier) && ! lineIsAlive(ep->service) && ep->service_aborts == 1,
            "local carrier Stop did not settle exact owned service after source admission closure");
    finishRuntime();
}

static void caseClientTransportFinish(void)
{
    testCaseSet("transport loss retires the owned transport before closing its application");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    fixture.require_dead_transport = true;
    tunnelCloseFrom(fixture.wire, ep->transport);
    require(! lineIsAlive(ep->transport) && ! kcpSessionIsAlive(ep->client_session),
            "transport Finish returned with a live transport or driver");
    require(! lineIsAlive(ep->app) && ep->app_aborts == 1 && ep->transport_finishes == 0,
            "transport loss failed to finish its independent application or reflected Finish");
    teardown();
}

static void caseRefusedCarrierInit(void)
{
    testCaseSet("server timer refusal retires a carrier before publication");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    fixture.carrier = twfObservedLine(fixture.wire);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(fixture.carrier), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture.carrier), IP_PROTO_UDP);
    fail_timer = 1;
    tunnelNextUpstreamInit(fixture.wire, fixture.carrier);
    require(! fail_timer && ! lineIsAlive(fixture.carrier) && fixture.carrier_finishes == 1 && ! fixture.service_inits,
            "refused carrier failed to settle only its borrowed line");
    teardown();
}

static void caseServerCarrierFinish(void)
{
    testCaseSet("borrowed carrier loss detaches both services before the first Finish");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *first = openApp();
    established(first);
    endpoint_t *second = openApp();
    established(second);
    fixture.finish_sibling_service = first;
    unsigned emitted               = fixture.emitted[1];
    tunnelCloseFrom(fixture.wire, fixture.carrier);
    require(fixture.carrier_finishes == 0 && fixture.finish_sibling_service == NULL && first->service_aborts == 1 &&
                second->service_aborts == 1,
            "carrier loss reflected Finish or repeated a sibling's independently initiated Finish");
    require(! lineIsAlive(first->service) && ! lineIsAlive(second->service) &&
                ! kcpSessionIsAlive(first->server_session) && ! kcpSessionIsAlive(second->server_session),
            "carrier loss returned with a live service or driver");
    require(fixture.emitted[1] == emitted && fixture.wire_pauses[1] == 0 && fixture.wire_resumes[1] == 0,
            "retiring sibling service sent output or pressure toward the closed carrier");
    teardown();
}

static void caseCarrierInputLimits(void)
{
    testCaseSet("server checks byte and allocation limits on each delivered carrier datagram");
    for (unsigned charge = 0; charge < 2; ++charge)
    {
        fixture_t fixture;
        setup(&fixture, false, 1000, 1000, 1500);
        endpoint_t *ep = openApp();
        established(ep);
        buffer_pool_t *pool = lineGetBufferPool(fixture.carrier);
        sbuf_t        *buf  = bufferpoolGetBestFit(pool, kKcpInputByteLimit, 0);
        sbufSetLength(buf, kKcpInputByteLimit);
        memoryZero(sbufGetMutablePtr(buf), kKcpInputByteLimit);
        tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, buf);
        require(lineIsAlive(fixture.carrier), "in-budget malformed datagram retired the carrier");
        buf = bufferpoolGetBestFit(pool, (charge ? kKcpInputChargeLimit : kKcpInputByteLimit) + 1, 0);
        sbufSetLength(buf, charge ? 1 : kKcpInputByteLimit + 1);
        tunnelNextUpstreamPayload(fixture.wire, fixture.carrier, buf);
        require(! lineIsAlive(fixture.carrier) && ! lineIsAlive(ep->service) && fixture.carrier_finishes == 1 &&
                    ep->service_aborts == 1,
                "oversized carrier input did not retire both participants exactly once");
        teardown();
    }
}
static void caseParkedCarrier(void)
{
    testCaseSet("KCP pressure waits for an actual carrier handoff");
    for (unsigned server = 0; server < 2; ++server)
    {
        fixture_t fixture;
        setup(&fixture, true, 1000, 1000, 1500);
        endpoint_t *ep = openApp();
        established(ep);
        line_t *carrier = server ? fixture.carrier : ep->transport;
        twfParkPayload(&fixture.write_gate, fixture.wire, carrier, ! server);
        sendBytes(ep, server, 1);
        pump(50);
        require(tunnelPayloadPending(carrier, ! server) && ! tunnelDispatchHasRunnableEntries(carrier),
                "KCP did not park a datagram");
        twfReholdBeforeReplay(&fixture.write_gate);
        require(ep->pauses[server] == 1 && ep->resumes[server] == 0, "carrier Resume overtook a parked KCP datagram");
        sendBytes(ep, server, 65535);
        pump(50);
        require(ep->received[server] == 0 && ep->resumes[server] == 0, "parked KCP flight escaped");
        twfReleasePayload(&fixture.write_gate);
        pump(500);
        require(ep->received[server] == 65536 && ep->resumes[server] == 1, "KCP flight stalled after unblock");
        line_t *application     = server ? ep->app : ep->service;
        fixture.park_next_write = application;
        sendBytes(ep, server, 1);
        pump(50);
        require(! fixture.park_next_write && tunnelPayloadPending(application, ! server),
                "KCP did not hand off the first record before adapter pressure");
        twfReholdBeforeReplay(&fixture.write_gate);
        require(ep->received[server] == 65536 && ! fixture.wire_pauses[! server],
                "a transient release replayed a parked record or held the UDP carrier");
        twfReleasePayload(&fixture.write_gate);
        pump(50);
        require(ep->received[server] == 65537 && ! fixture.wire_resumes[! server],
                "the parked record lost data or stranded carrier reads");
        teardown();
    }
}

static void caseAdvisorySignals(void)
{
    testCaseSet("repeat advisory signals map split lines without gating due KCP output");
    fixture_t fixture;
    setup(&fixture, false, 1000, 1000, 1500);
    endpoint_t *ep = openApp();
    established(ep);
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldPressure(fixture.source, ep->app, false);
        tunnelHoldPressure(fixture.wire, ep->transport, true);
        tunnelHoldPressure(fixture.wire, fixture.carrier, false);
        tunnelHoldPressure(fixture.service, ep->service, true);
    }
    require(ep->paused[0] && ep->paused[1] && ! fixture.wire_pauses[0] && ! fixture.wire_pauses[1],
            "carrier pressure did not stop the senders independently of application receive pressure");
    unsigned emitted = fixture.emitted[0] + fixture.emitted[1];
    sendBytes(ep, 0, 10001);
    pump(150);
    require(! ep->received[0] && fixture.emitted[0] + fixture.emitted[1] > emitted && ! ep->resumes[0],
            "a blocked reader received DATA or suppressed all protocol traffic");
    tunnelReleaseUpstreamInput(fixture.service, ep->service);
    pump(150);
    require(ep->received[0] == 10001 && ! ep->resumes[0] && ! ep->resumes[1],
            "carrier pressure blocked admitted data or released a producer early");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelReleaseDownstreamInput(fixture.source, ep->app);
        tunnelReleaseUpstreamInput(fixture.wire, ep->transport);
        tunnelReleaseDownstreamInput(fixture.wire, fixture.carrier);
        tunnelReleaseUpstreamInput(fixture.service, ep->service);
    }
    require(! ep->paused[0] && ! ep->paused[1] && ep->resumes[0] == 1 && ep->resumes[1] == 1 &&
                ! fixture.wire_pauses[0] && ! fixture.wire_pauses[1],
            "a repeated release stranded a producer or resumed one twice");
    teardown();
}
static void caseDeferredPressure(bool fec)
{
    for (unsigned nested_resume = 0; nested_resume < 2; ++nested_resume)
    {
        testCaseSet("service Init inherits current carrier pressure and can release it");
        fixture_t fixture;
        setup(&fixture, fec, 1000, 1000, 1500);
        fixture.resume_during_init = nested_resume != 0;
        endpoint_t *ep             = openApp();
        tunnelHoldPressure(fixture.wire, fixture.carrier, false);
        tunnelHoldPressure(fixture.wire, fixture.carrier, false);
        established(ep);
        require(ep->pauses[1] == 1 && ep->resumes[1] == (nested_resume ? 1U : 0U),
                "service lost its inherited hold or missed the release during Init");
        teardown();
    }
}

static void caseDeferredCombinedPressure(bool fec)
{
    static const struct
    {
        const char *name;
        bool        pre_paused, pause_during_init, resume_during_init;
    } cases[] = {
        {"deferred carrier Pause survives local pressure during Init", true, false, false},
        {"repeated carrier Pause during Init preserves one deferred Pause", true, true, false},
        {"carrier Resume during Init leaves local pressure active", true, false, true},
        {"carrier Pause during Init does not repeat the local Pause", false, true, false},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].name);
        fixture_t fixture;
        setup(&fixture, fec, 1000, 1000, 1500);
        fixture.early_service_output = true;
        fixture.pause_during_init    = cases[i].pause_during_init;
        fixture.resume_during_init   = cases[i].resume_during_init;
        endpoint_t *ep               = openApp();
        if (cases[i].pre_paused)
            carrierPressure(ep, true, true);
        established(ep);
        require(ikcp_waitsnd(kcpSessionControlBlock(ep->server_session)) > 2,
                "service Init output did not establish local KCP pressure");
        require(ep->pauses[1] == 1 && ep->resumes[1] == 0 && ep->paused[1],
                "combined Init pressure lost or repeated the initial service Pause");
        pump(500);
        require(ep->received[1] == 130001 && ikcp_waitsnd(kcpSessionControlBlock(ep->server_session)) < 2,
                "deferred combined pressure stopped Init payload or ACK progress");
        if (! cases[i].resume_during_init)
        {
            require(ep->resumes[1] == 0 && ep->paused[1],
                    "ACK progress released the deferred application hold while the carrier remained paused");
            carrierPressure(ep, true, false);
        }
        require(ep->resumes[1] == 1 && ! ep->paused[1],
                "clearing both deferred pressure holds did not resume the service reader");
        teardown();
    }
}

static void caseDeferredPauseFinish(bool fec)
{
    testCaseSet("service Finish during deferred local Pause drains Init output without an Est");
    fixture_t fixture;
    setup(&fixture, fec, 1000, 1000, 1500);
    fixture.service_est_phase       = kEstManual;
    fixture.early_service_output    = true;
    fixture.resume_during_init      = true;
    fixture.service_pressure_action = kServicePressureFinishOnPause;
    endpoint_t *ep                  = openApp();
    carrierPressure(ep, true, true);
    pump(500);
    require(ep->pauses[1] == 1 && fixture.service_pressure_closes == 1 && ! lineIsAlive(ep->service),
            "deferred Pause did not synchronously retire the service");
    requireStateZero(ep->service, fixture.server);
    require(ep->resumes[1] == 0 && fixture.carrier_est_relays == 0 && ep->service_finishes == 0,
            "retired service received a pressure, Est or Finish callback");
    require(ep->received_at_finish[1] == 130001 && ep->app_finishes == 1, "deferred Pause lost accepted Init output");
    teardown();
}
#include "receive_cases.h"
#include "session_extra_cases.h"

static void caseKeepaliveTimer(bool fec)
{
    testCaseSet("worker timer sends keepalives and expires idle KCP before its long update interval");
    fixture_t fixture;
    setupWithSettings(&fixture, fec, 1000, 1000, 1500, 1500, ",\"kcp-interval-ms\":5000,\"no-recv-timeout-ms\":1000");
    endpoint_t *ep = openApp();
    established(ep);
    sbuf_t *ignored = kcpControlCreate(getCurrentWorkerBufferPool(),
                                       kKcpReady,
                                       kcpSessionClientNonce(ep->client_session),
                                       kcpSessionServerNonce(ep->client_session),
                                       kcpSessionSettings(ep->client_session));
    require(ignored != NULL, "keepalive fixture did not create a duplicate READY");

    /* Let both wakeups become due. Deliver ignored input just before the
     * worker loop can dispatch its timers. */
    clock_us += 100000;
    wloopUpdateTime(getWorkerLoop(0));
    deliver((packet_t) {copyPacket(ignored), ep, 1});
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    sbuf_t *client_ping = extraFindRecord(ep, 0, 81, kKcpFramePing);
    sbuf_t *server_ping = extraFindRecord(ep, 1, 81, kKcpFramePing);
    require(client_ping && server_ping, "due KCP keepalive waited for regular update or ignored input delayed it");
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), client_ping);

    /* Lose the first ping in each direction. Inspect both timer-driven retries
     * before delivering either one, so incoming traffic cannot trigger the flush. */
    extraDiscardQueuedWire();
    const uint32_t now          = (uint32_t) (clock_us / 1000);
    const uint32_t client_retry = ikcp_check(kcpSessionControlBlock(ep->client_session), now) - now;
    const uint32_t server_retry = ikcp_check(kcpSessionControlBlock(ep->server_session), now) - now;
    const uint32_t retry_delay  = max(client_retry, server_retry);
    require(retry_delay > 0 && retry_delay < 900, "fixture needs a retry deadline before receive expiry");
    clock_us += (uint64_t) retry_delay * 1000;
    wloopUpdateTime(getWorkerLoop(0));
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        sbuf_t *retry = extraFindRecord(ep, direction, 81, kKcpFramePing);
        require(retry != NULL, "worker timer did not retransmit the lost ping at the KCP retry deadline");
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), retry);
    }
    flushWire();
    for (unsigned period = 0; period < 3; ++period)
    {
        const unsigned client_emitted = fixture.emitted[0];
        const unsigned server_emitted = fixture.emitted[1];
        pump(1000);
        require(kcpSessionIsReady(ep->client_session) && kcpSessionIsReady(ep->server_session) &&
                    fixture.emitted[0] > client_emitted && fixture.emitted[1] > server_emitted,
                "healthy idle pair did not exchange keepalives across an entire idle interval");
    }

    /* Set the client's last valid receive to this exact clock tick with a
     * captured peer packet, then cut off all further peer traffic. */
    extraDiscardQueuedWire();
    fixture.drop_kind      = fec ? kKcpWireFec : kKcpWirePacket;
    fixture.drop_direction = 1;
    fixture.drop_remaining = 100;
    deliver((packet_t) {server_ping, ep, 1});
    advance(999);
    deliver((packet_t) {ignored, ep, 1});
    require(kcpSessionIsReady(ep->client_session), "client expired before its receive deadline");
    advance(1);
    require(! kcpSessionIsAlive(ep->client_session) && ep->app_aborts == 1,
            "receive-idle timer failed to expire at equality after only ignored traffic");
    teardown();
}

static void caseAckBatchKeepalive(bool fec, unsigned ack_batch)
{
    testCaseSet("batched receiver acknowledges a keepalive and its retry before its periodic update");
    fixture_t fixture;
    char      server_settings[128];
    snprintf(server_settings,
             sizeof(server_settings),
             ",\"ping-interval-ms\":10000,\"no-recv-timeout-ms\":30000,\"kcp-interval-ms\":1000,\"kcp-ack-batch\":%u",
             ack_batch);
    setupWithPeerSettings(&fixture,
                          fec,
                          1000,
                          1000,
                          1500,
                          1500,
                          ",\"ping-interval-ms\":100,\"no-recv-timeout-ms\":400,\"kcp-interval-ms\":10",
                          server_settings);
    endpoint_t *ep = openApp();
    established(ep);

    advance(100);
    const ikcpcb *client = kcpSessionControlBlock(ep->client_session);
    sbuf_t       *ack    = extraFindRecord(ep, 1, 82, -1);
    require(client->nsnd_buf == 1 && ack != NULL, "first keepalive did not get an immediate ACK");
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), ack);
    extraDiscardQueuedWire(); /* Lose the reply, including any FEC repair shard. */

    const struct IKCPSEG *ping        = iqueue_entry(client->snd_buf.next, struct IKCPSEG, node);
    const IUINT32         now         = (IUINT32) (clock_us / 1000);
    const IUINT32         retry_delay = ping->resendts - now;
    require(ping->len == 1 && (uint8_t) ping->data[0] == kKcpFramePing && retry_delay > 0 && retry_delay < 300 &&
                ikcp_check(kcpSessionControlBlock(ep->server_session), now) - now > retry_delay,
            "fixture needs a PING retry before the receive deadline and the server update");
    advance(retry_delay);
    require(client->xmit == 1, "the client did not retransmit its unacknowledged PING");
    flushDirection(1);
    require(ikcp_waitsnd(client) == 0, "duplicate PING waited for the server's periodic ACK flush");

    pump(1200);
    require(kcpSessionIsReady(ep->client_session) && kcpSessionIsReady(ep->server_session),
            "the idle pair expired with keepalives crossing the wire");
    sendBytes(ep, 0, 1);
    pump(20);
    require(ep->received[0] == 1, "the application could not transfer data after the idle period");
    teardown();
}

static uint16_t segmentReceiveWindow(const uint8_t *segment)
{
    return (uint16_t) (segment[6] | (uint16_t) segment[7] << 8);
}

static void caseSaturatedReceiveWindow(bool fec)
{
    for (unsigned window = UINT16_MAX; window <= UINT16_MAX + 1U; ++window)
    {
        testCaseSet("large KCP receive window saturates its wire field and transfers beyond the first flight");
        fixture_t fixture;
        char      settings[128];
        snprintf(settings,
                 sizeof(settings),
                 ",\"no-recv-timeout-ms\":2000,\"kcp-recv-window\":%u,\"kcp-send-window\":32",
                 window);
        setupWithSettings(&fixture, fec, 1000, 1000, 1500, 1500, settings);
        endpoint_t *ep = openApp();
        established(ep);
        ikcpcb *receiver = kcpSessionControlBlock(ep->server_session);
        require(receiver->rcv_wnd == window && receiver->nrcv_que == 0, "configured local receive window changed");
        sendBytes(ep, 0, 70001);
        pump(500);
        require(fixture.saved_ack != NULL && fixture.saved_ack_direction == 1,
                "receiver did not acknowledge the first flight");
        size_t         ack_size = 0;
        const uint8_t *ack      = extraKcpBody(fixture.saved_ack, &ack_size);
        require(ack != NULL && ack_size >= 24 && ack[4] == 82 && segmentReceiveWindow(ack) == UINT16_MAX,
                "empty receive queue did not advertise a saturated 16-bit window");
        require(ep->received[0] == 70001 && ikcp_waitsnd(kcpSessionControlBlock(ep->client_session)) == 0,
                "saturated window failed to transmit and acknowledge every ordered byte");
        teardown();
    }
}

typedef struct receive_window_sample_s
{
    unsigned count;
    uint16_t window;
    uint8_t  command;
} receive_window_sample_t;

static int captureReceiveWindow(const char *buffer, int length, ikcpcb *kcp, void *user)
{
    discard                  kcp;
    receive_window_sample_t *sample = user;
    const uint8_t           *bytes  = (const uint8_t *) buffer;
    for (int offset = 0; offset < length;)
    {
        require(length - offset >= 24, "window test got an incomplete KCP segment");
        const uint8_t *segment = bytes + offset;
        const uint32_t body    = le32(segment + 20);
        require(body <= (uint32_t) (length - offset - 24), "window test got an incomplete KCP segment body");
        ++sample->count;
        sample->window  = segmentReceiveWindow(segment);
        sample->command = segment[4];
        offset += 24 + (int) body;
    }
    return 0;
}

/* Exercise KCP before the application can drain it. Use exact allocation
 * sizes, including the native segment, to reach both byte boundaries. */
static void pushCharged(ikcpcb *kcp, uint32_t sn, size_t cost, bool with_ack)
{
    uint8_t      packet[kKcpMaximumPacketSize] = {[4] = 81, [6] = 128};
    const size_t payload                       = cost - sizeof(struct IKCPSEG);
    size_t       size                          = kKcpSegmentHeaderSize + payload;
    require(cost > sizeof(struct IKCPSEG) && size + kKcpSegmentHeaderSize <= sizeof(packet), "invalid PUSH geometry");
    receiveWrite32(packet + 12, sn);
    receiveWrite32(packet + 20, (uint32_t) payload);
    packet[size - 1] = (uint8_t) sn;
    if (with_ack)
    {
        // ACK sequence zero *after* a refused PUSH in the same datagram.
        packet[size + 4] = 82;
        packet[size + 6] = 7;
        size += kKcpSegmentHeaderSize;
    }
    require(! ikcp_input(kcp, (const char *) packet, (long) size), "KCP refused a valid mixed packet");
}

static void caseReceiveBytes(void)
{
    testCaseSet("KCP admission reserves a missing head and preserves reverse ACKs on refusal");
    enum
    {
        unit = 60 * 1024,
        full = 64
    };
    receive_window_sample_t sample = {0};
    size_t                  shared = 0;
    ikcpcb                 *kcp    = ikcp_create(0, &sample);
    kcp->rcv_shared_bytes          = &shared;
    ikcp_setoutput(kcp, captureReceiveWindow);
    ikcp_nodelay(kcp, 1, 10, 2, 1);
    require(ikcp_send(kcp, "x", 1) == 1, "reverse write failed");
    ikcp_update(kcp, 1);
    require(kcp->nsnd_buf == 1, "reverse segment was not in flight");
    for (unsigned sn = 1; sn <= full; ++sn)
        pushCharged(kcp, sn, unit, false);
    require(kcp->nrcv_buf == full && ! kcp->rcv_nxt && shared == IKCP_RECV_SESSION - IKCP_RECV_RESERVED,
            "reordered segments did not fill exactly the nonreserved space");
    pushCharged(kcp, full + 1, unit, true);
    require(! ikcp_waitsnd(kcp) && kcp->rmt_wnd == 7 && kcp->ackcount == full && kcp->nrcv_buf == full,
            "a refused segment earned an ACK or prevented processing the next command");
    pushCharged(kcp, 1, unit, false);
    require(kcp->ackcount == full + 1 && shared == full * unit, "duplicate charged storage again or lost its ACK");
    pushCharged(kcp, 0, unit, false);
    require(! kcp->nrcv_buf && kcp->nrcv_que == full + 1 && shared == (full + 1) * unit - IKCP_RECV_RESERVED,
            "the missing segment failed to convert buffered data into ordered records");
    for (unsigned sn = full + 1; sn <= full + 3; ++sn)
        pushCharged(kcp, sn, unit, false);
    pushCharged(kcp, full + 4, IKCP_RECV_RESERVED - 4 * unit, false);
    const unsigned before = kcp->ackcount;
    pushCharged(kcp, full + 5, unit, false);
    require(kcp->rcv_queued_bytes == IKCP_RECV_SESSION && kcp->ackcount == before && kcp->rcv_nxt == full + 5,
            "the session crossed its byte ceiling or ACKed missing bytes");

    ikcp_flush(kcp);
    require(! sample.window, "a full byte allowance still advertised receive space");
    char data[unit];
    for (unsigned sn = 0; sn <= full + 5; sn++)
    {
        const int n = ikcp_recv(kcp, data, sizeof(data));
        require(n > 0 && (uint8_t) data[n - 1] == sn, "replay duplicated or skipped a segment");
        if (! sn)
        {
            sample.count = 0;
            ikcp_flush(kcp);
            require(sample.count && sample.command == 84 && sample.window, "byte release did not advertise recovery");
            pushCharged(kcp, full + 5, unit, false);
        }
    }
    require(! shared && ! kcp->rcv_queued_bytes && ! kcp->nrcv_que, "draining left receive charges");
    ikcp_release(kcp);
}

static void caseSharedReceiveBytes(void)
{
    testCaseSet("KCP sessions share a bounded reorder allowance and retain independent head space");
    enum
    {
        unit     = 60 * 1024,
        sessions = 13
    };
    size_t  shared = 0;
    ikcpcb *group[sessions];
    for (unsigned i = 0; i < sessions; i++)
    {
        group[i]                   = ikcp_create(0, NULL);
        group[i]->rcv_shared_bytes = &shared;
        for (unsigned sn = 1; sn <= 64 && shared < IKCP_RECV_SHARED; ++sn)
            pushCharged(group[i], sn, min((size_t) unit, IKCP_RECV_SHARED - shared), false);
    }
    require(shared == IKCP_RECV_SHARED, "shared test did not reach exact capacity");
    ikcpcb *sibling           = ikcp_create(0, NULL);
    sibling->rcv_shared_bytes = &shared;
    pushCharged(sibling, 1, unit, false);
    require(! sibling->ackcount && ! sibling->nrcv_buf, "new out-of-order DATA exceeded the carrier budget");
    pushCharged(sibling, 0, unit, false);
    require(sibling->nrcv_que == 1 && shared == IKCP_RECV_SHARED, "a full carrier blocked a sibling's first record");
    ikcp_drop_receive(group[0]);
    require(shared == IKCP_RECV_SHARED - 64 * unit, "terminal retirement retained shared bytes");
    pushCharged(sibling, 1, unit, false);
    require(sibling->rcv_nxt == 2, "retransmission after retirement failed");
    ikcp_release(sibling);
    for (unsigned i = 0; i < sessions; i++)
        ikcp_release(group[i]);
    require(! shared, "a closed carrier leaked receive credit");
}

static void caseFragmentAndAckLimit(void)
{
    testCaseSet("one-byte DATA tails are not CLOSE and repeated ACKs remain bounded");
    ikcpcb *kcp         = ikcp_create(0, NULL);
    kcp->defer_ack_byte = kKcpFrameClose;
    uint8_t head[25]    = {[4] = 81, [5] = 1, [6] = 128, [20] = 1, [24] = kKcpFrameData};
    uint8_t tail[25]    = {[4] = 81, [6] = 128, [12] = 1, [20] = 1, [24] = kKcpFrameClose};
    require(! ikcp_input(kcp, (const char *) tail, sizeof(tail)) && ! kcp->ackcount,
            "out-of-order control acknowledged early");
    require(! ikcp_input(kcp, (const char *) head, sizeof(head)), "missing first fragment rejected");
    char data[2];
    require(ikcp_recv(kcp, data, sizeof(data)) == 2 && (uint8_t) data[1] == kKcpFrameClose && kcp->ackcount == 2,
            "a fragmented payload ending in 0xff stalled");
    for (unsigned i = 0; i < IKCP_ACK_LIMIT; ++i)
        require(! ikcp_input(kcp, (const char *) tail, sizeof(tail)), "duplicate segment rejected");
    require(kcp->ackcount == IKCP_ACK_LIMIT && kcp->ackblock == IKCP_ACK_LIMIT && ! kcp->rcv_queued_bytes,
            "duplicates expanded ACK storage or reentered the queue");
    ikcp_release(kcp);
}

static void caseFullReceiveWindow(void)
{
    testCaseSet("a genuinely full KCP receive queue advertises zero and reports freed space");
    receive_window_sample_t sample = {0};
    ikcpcb                 *kcp    = ikcp_create(0, &sample);
    ikcp_setoutput(kcp, captureReceiveWindow);
    ikcp_update(kcp, 1);

    uint8_t push[25] = {[4] = 81, [6] = 128, [20] = 1};
    for (uint32_t sequence = 0; sequence < kcp->rcv_wnd; ++sequence)
    {
        receiveWrite32(push + 12, sequence);
        require(ikcp_input(kcp, (const char *) push, sizeof(push)) == 0, "KCP refused in-window PUSH");
    }
    require(kcp->nrcv_que == kcp->rcv_wnd, "window test did not fill the actual receive queue");
    ikcp_flush(kcp);
    require(sample.count > 0 && sample.command == 82 && sample.window == 0,
            "full receive queue did not advertise zero in its ACK");

    char byte;
    require(ikcp_recv(kcp, &byte, sizeof(byte)) == 1, "KCP did not free one segment's receive capacity");
    sample.count = 0;
    ikcp_flush(kcp);
    require(sample.count > 0 && sample.command == 84 && sample.window == 1,
            "reopened receive queue did not advertise its newly available segment");
    ikcp_release(kcp);
}

static void caseWirePrimitives(void)
{
    testCaseSet("golden envelope/settings and checked deadline fixtures");
    uint8_t cn[16], sn[16];
    for (unsigned i = 0; i < 16; ++i)
    {
        cn[i] = (uint8_t) (i + 1);
        sn[i] = (uint8_t) (i + 17);
    }
    kcp_settings_t       settings = {.close_ms = 30000, .data_shards = 2, .parity_shards = 1};
    sbuf_t              *packet   = kcpControlCreate(getCurrentWorkerBufferPool(), kKcpChallenge, cn, sn, &settings);
    static const uint8_t prefix[] = {0x57, 0x57, 0x4b, 0x43, 2, 0, 0, 8};
    static const uint8_t body[]   = {0, 0, 0x75, 0x30, 2, 1, 0, 0};
    require(packet && sbufGetLength(packet) == 48, "golden control size changed");
    const uint8_t *bytes = sbufGetRawPtr(packet);
    require(! memcmp(bytes, prefix, 8) && ! memcmp(bytes + 8, cn, 16) && ! memcmp(bytes + 24, sn, 16) &&
                ! memcmp(bytes + 40, body, 8),
            "golden network-order fixture changed");
    kcp_wire_t     wire;
    kcp_settings_t decoded;
    require(kcpWireDecode(bytes, 48, &wire) && kcpSettingsDecode(wire.body, wire.body_len, &decoded) &&
                kcpSettingsEqual(&settings, &decoded),
            "golden settings did not roundtrip");
    require(! kcpWireDecode(bytes, 47, &wire) && ! kcpWireDecode(bytes, 39, &wire), "truncated envelope accepted");
    for (unsigned at = 0; at < 8; ++at)
    {
        sbuf_t *bad = copyPacket(packet);
        sbufGetMutablePtr(bad)[at] ^= at == 4 ? 0x80 : 1;
        require(! kcpWireDecode(sbufGetRawPtr(bad), sbufGetLength(bad), &wire), "malformed header accepted");
        bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), bad);
    }
    const uint8_t invalid_settings[][8] = {{0, 0, 0, 0, 0, 0, 0, 0},
                                           {0x80, 0, 0, 0, 0, 0, 0, 0},
                                           {0, 0, 0, 1, 1, 0, 0, 0},
                                           {0, 0, 0, 1, 0, 1, 0, 0},
                                           {0, 0, 0, 1, 255, 1, 0, 0},
                                           {0, 0, 0, 1, 0, 0, 1, 0},
                                           {0, 0, 0, 1, 0, 0, 0, 1}};
    for (unsigned i = 0; i < ARRAY_SIZE(invalid_settings); ++i)
        require(! kcpSettingsDecode(invalid_settings[i], 8, &decoded), "invalid handshake settings accepted");
    require(! kcpSettingsDecode(body, 7, &decoded) && ! kcpSettingsDecode(body, 9, &decoded),
            "incorrect settings body length accepted");
    require(kcpDeadline(UINT64_MAX - 1, 1000) == UINT64_MAX, "deadline arithmetic overflowed");
    require(kcpDeadline(100, 30000) == 30100, "deadline changed its original origin");
    bufferpoolReuseBuffer(getCurrentWorkerBufferPool(), packet);
}
int kcpSessionCases(const char *selection)
{
    if (! strcmp(selection, "session"))
        caseShutdownPhases();

    const unsigned timers_at_start = startRuntime();
    if (! strcmp(selection, "session"))
    {
        for (unsigned fec = 0; fec < 2; ++fec)
        {
            for (unsigned direction = 0; direction < 2; ++direction)
            {
                caseRetainedReceive(fec != 0, direction);
                caseReplyBehindFinish(fec != 0, direction, false);
                caseReplyBehindFinish(fec != 0, direction, true);
                casePeerCloseBehindSendGate(fec != 0, direction, true);
                casePeerCloseBehindSendGate(fec != 0, direction, false);
            }
            for (unsigned direction = 0; direction < 2; ++direction)
                for (unsigned loss = 0; loss < 3; ++loss)
                    caseTransferClose(fec != 0, direction, loss);
            for (unsigned direction = 0; direction < 2; ++direction)
                for (unsigned larger_client = 0; larger_client < 2; ++larger_client)
                    caseAsymmetricMtu(fec != 0, direction, larger_client != 0);
            for (unsigned kind = kKcpHello; kind <= kKcpReady; ++kind)
                caseHandshakeLoss(fec != 0, kind, kind % 2 == 0);
            caseDeferredPressure(fec != 0);
            caseDeferredCombinedPressure(fec != 0);
            caseDeferredPauseFinish(fec != 0);
            caseLargeFlight(fec != 0, false);
            caseLargeFlight(fec != 0, true);
            caseBothReadersPaused(fec != 0);
            caseSharedCarrierSlowService(fec != 0, false);
            caseSharedCarrierSlowService(fec != 0, true);
            caseZeroWindowReopen(fec != 0);
            caseKeepaliveTimer(fec != 0);
            caseAckBatchKeepalive(fec != 0, 0);
            caseAckBatchKeepalive(fec != 0, 32);
            caseSaturatedReceiveWindow(fec != 0);
            caseFinishBeforeReady(fec != 0);
            caseEarlyOutput(fec != 0);
            for (unsigned mode = 0; mode < 3; ++mode)
                caseReadyAdmission(fec != 0, mode);
            caseReadyAbort(fec != 0);
            caseServiceInitBacklog(fec != 0, false);
            caseServiceInitBacklog(fec != 0, true);
            caseSimultaneous(fec != 0, false);
            caseSimultaneous(fec != 0, true);
            caseReceiveOnlyExpiry(fec != 0);
            caseZeroWindow(fec != 0);
            caseDeadline(fec != 0);
            caseReconnect(fec != 0);
            caseOuterRejection(fec != 0);
        }
        caseClientLocalAbort();
        caseConfiguredPeer();
        for (unsigned server = 0; server < 2; ++server)
        {
            caseShutdownDuringFinish(server != 0);
            caseCloseWithPausedReader(server != 0, false);
            caseCloseWithPausedReader(server != 0, true);
            caseCarrierLossDuringClose(server != 0);
            caseCloseBehindHeldData(server != 0);
        }
        caseAdvisorySignals();
        caseParkedCarrier();
        for (unsigned side = 0; side < 2; ++side)
        {
            casePausedReply(side, false);
            casePausedReply(side, true);
            caseParkedReaderEOF(side, false);
            caseParkedReaderEOF(side, true);
        }
        caseLinkedSendDeadline();
        casePressureDuringCarrierBatch();
        caseSharedCarrierPressure();
        caseSharedCarrierAdmission();
        caseSharedCarrierPressureReentry();
        caseSiblingPressureDuringRelay();
        caseAssociationReadiness(kEstOnServicePayload);
        caseAssociationReadiness(kEstOnServiceInit);
        caseAssociationReadiness(kEstOnServicePause);
        caseServiceRetiredDuringInitReadiness();
        caseCapacity();
        kcpExtraCases();
        kcpSettingsGeometryCases();
        caseFullReceiveWindow();
        caseReceiveBytes();
        caseSharedReceiveBytes();
        caseFragmentAndAckLimit();
        caseWirePrimitives();
    }
    else
    {
        bool server = ! strcmp(selection, "server");
        if (server)
        {
            caseRefusedCarrierInit();
            caseServerCarrierFinish();
            caseCarrierInputLimits();
        }
        else
            caseClientTransportFinish();
        caseCarrierLossDuringClose(server);
        for (unsigned fec = 0; fec < 2; ++fec)
            for (carrier_end_t ending = kReaderOpen; ending <= kGatedSend; ++ending)
                caseCarrierEndWithParkedReply(fec != 0, ! server, ending);
        caseShutdownDuringFinish(server);
        caseCloseWithPausedReader(server, false);
        for (unsigned failure = 0; failure < 3; ++failure)
            caseFailure(failure, server);
        casePressure(server, false);
        caseCombinedPressure(server);
        caseCombinedPressureResumeFinish(server);
        if (! server)
            casePressure(server, true);
        else
            for (unsigned fec = 0; fec < 2; ++fec)
                for (unsigned action = kServicePressureNestedPayload; action <= kServicePressureFinishOnResume;
                     ++action)
                    caseServerPressureReentry(fec != 0, action);
        caseReceiveMessages(server);
        caseIncompleteTooLarge(server);
        caseMalformedReplyAfterFinish(server);
    }
    require(twfComponentTimers(getWorkerLoop(0)) == timers_at_start, "node timer root survived focused fixtures");
    caseCarrierStopReentry(timers_at_start);
    printf("kcp_%s: all cases passed\n", selection);
    return 0;
}
