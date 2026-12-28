/* Real client/codec with ordinary buffers, owner-worker loops and mock L4
 * neighbors. Tests assert wire bytes, FIFO, datagrams and exact-line settlement;
 * independent protocol vectors are in vmess_crypto_test.
 * CTest: waterwall.vmess_client_runtime_unit, Debug and Release. */
#include "VmessClient/internal.h"
#include "fixtures/dispatch_timers.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/flow_probe.h"
#include "fixtures/protocols/proxy_deadline.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#include "vectors.h"

static bool refuse_first_payload_reset;
bool        __real_wtimerReset(wtimer_t *, uint32_t);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool        __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    return ! refuse_first_payload_reset && __real_wtimerReset(timer, timeout_ms);
}

enum
{
    kCaptureSize = 5 * 1024 * 1024
};
enum
{
    kCloseApplication   = 3,
    kCloseTransport     = 4,
    kInitEstWithPayload = 13,
    kInitQuiesce,
    kInitAdmissionClosed,
    kFinishDirectDuringTerminal,
    kInitQueuedCarrier,
    kInitStopBeforeCarrier,
    kQueueAtLimit,
    kQueueOversized
};
typedef struct client_fixture_s
{
    twf_worker_env_t       env;
    worker_t               workers[2];
    buffer_pool_t         *buffer_pools[2];
    wloop_t               *loops[2];
    tunnel_chain_t        *chain;
    node_t                 node;
    tunnel_t              *client, *prev, *next;
    line_t                *application, *carrier;
    sbuf_t                *wire_batch;
    uint8_t                up[kCaptureSize], down[kCaptureSize];
    size_t                 up_size, down_size, request_size, up_size_at_finish;
    size_t                 last_wire_capacity, queued_bytes;
    unsigned               init_count, est_count, up_calls, down_calls, finishes, transport_finishes, pauses, resumes;
    uint32_t               datagram_sizes[16];
    unsigned               action, boundary;
    int                    limit_step;
    bool                   charge_limit;
    bool                   udp, request_parsed, response_started;
    vmess_request_header_t request;
    vmess_body_ctx_t       response_encoder;
    uint8_t                response_key[16], response_iv[16];
} client_fixture_t;
static client_fixture_t f;
static wid_t            fixture_wid;
static unsigned         initial_action;
static unsigned         queued_before_init;
static const char      *initial_address;
static const char      *initial_resolved_ip;
static uint16_t         initial_port;
static unsigned         initial_protocol;
static bool             initial_pinned;

static sbuf_t *bytes(line_t *l, const void *data, size_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), (uint32_t) length, 64);
    if (length != 0)
        memoryCopy(sbufGetMutablePtr(buf), data, length);
    sbufSetLength(buf, (uint32_t) length);
    return buf;
}
static void sendApplication(const void *data, size_t length)
{
    tunnelNextUpstreamPayload(f.prev, f.application, bytes(f.application, data, length));
}
static void sendWire(const void *data, size_t length)
{
    tunnelPrevDownstreamPayload(f.next, f.carrier, bytes(f.carrier, data, length));
}
static void expectOnlyReason(vmessclient_reason_t expected)
{
    const vmessclient_tstate_t *ts = tunnelGetState(f.client);
    for (unsigned i = 0; i < kVmessClientReasonCount; ++i)
        twfRequire(atomicLoadU64Relaxed(&ts->stats.reasons[i]) == (uint64_t) (i == expected),
                   "wrong or duplicate client close reason");
}
static void finishApplication(void)
{
    tunnelCloseFrom(f.prev, f.application);
}
static void finishTransport(void)
{
    tunnelCloseFrom(f.next, f.carrier);
}
static void readRequest(void)
{
    if (f.request_parsed)
        return;
    vmessclient_tstate_t *ts     = tunnelGetState(f.client);
    uint16_t              length = 0;
    twfRequire(f.up_size >= VMESS_REQUEST_PREFIX_SIZE, "first output omitted request prefix");
    twfRequire(vmessRequestLengthOpen(ts->key.cmd_key, f.up, f.up + 16, f.up + 34, &length) == kWCryptoOk,
               "outgoing request length did not authenticate");
    f.request_size = VMESS_REQUEST_PREFIX_SIZE + length + 16;
    twfRequire(f.up_size >= f.request_size && f.request_size <= VMESS_REQUEST_WIRE_MAX,
               "first output split the request header");
    twfRequire(vmessRequestHeaderOpen(
                   ts->key.cmd_key, f.up, f.up + 34, f.up + VMESS_REQUEST_PREFIX_SIZE, length + 16, &f.request) ==
                   kWCryptoOk,
               "outgoing request did not authenticate");
    twfRequire(f.request.command == (f.udp ? 2 : 1), "request changed selected command");
    twfRequire(vmessResponseKeys(f.request.key, f.request.iv, f.response_key, f.response_iv) == kWCryptoOk,
               "response key derivation failed");
    f.request_parsed = true;
}
static size_t response(uint8_t *wire, size_t capacity, const void *body, size_t length, bool eof)
{
    readRequest();
    size_t size = 0, written = 0;
    if (! f.response_started)
    {
        twfRequire(capacity >= VMESS_RESPONSE_HEADER_SIZE, "fixture response capacity");
        twfRequire(vmessResponseHeaderSeal(f.response_key, f.response_iv, f.request.response, wire) == kWCryptoOk,
                   "response seal failed");
        size = VMESS_RESPONSE_HEADER_SIZE;
        twfRequire(vmessBodyInit(&f.response_encoder,
                                 f.response_key,
                                 f.response_iv,
                                 f.request.security,
                                 f.request.options,
                                 f.request.command,
                                 true,
                                 kVmessCounterWrap) == kWCryptoOk,
                   "response body initialization failed");
        if ((f.request.options & VMESS_OPTION_AUTH_LENGTH) != 0)
            twfRequire(vmessBodySetLengthMaterial(&f.response_encoder, f.request.key, f.request.iv) == kWCryptoOk,
                       "response authenticated length initialization failed");
        f.response_started = true;
    }
    if (length != 0 || eof)
    {
        twfRequire(vmessBodySeal(&f.response_encoder, body, length, eof, wire + size, capacity - size, &written) ==
                       kWCryptoOk,
                   "response body seal failed");
        size += written;
    }
    return size;
}
static void reply(const char *data)
{
    uint8_t wire[1024];
    size_t  length = response(wire, sizeof(wire), data, strlen(data), false);
    sendWire(wire, length);
}

/* Queued inputs cannot enter the active slot. They share the line's
 * allocation allowance with every retained input fragment. */
static void queueAtLimit(bool upload, bool oversized)
{
    const unsigned count = oversized ? 1 : f.charge_limit ? 1024 : 2;
    const unsigned calls = upload ? f.up_calls : f.down_calls;
    const size_t   overhead  = tunnelQueuedEventSize() + sizeof(sbuf_t) + kSbufAllocationAlignment + 64;
    size_t         remaining = kLinePayloadLimit - count * overhead;
    for (unsigned i = 0; i < count; ++i)
    {
        const int    step   = i + 1 == count ? f.limit_step : 0;
        const size_t   length   = oversized        ? (2 * kTunnelPayloadHandoffBytes) + 1
                                  : f.charge_limit ? 1024
                                                   : (2 * kTunnelPayloadHandoffBytes) / 2 + step;
        size_t         capacity = length;
        if (f.charge_limit)
        {
            capacity = (remaining / (count - i)) & ~(size_t) kCpuLineCacheSizeMin1;
            remaining -= capacity;
            capacity += step * (kCpuLineCacheSizeMin1 + 1);
        }
        sbuf_t *buf = twfTrackAcquired(sbufCreateWithPadding(capacity, 64));
        sbufSetLength(buf, length);
        memorySet(sbufGetMutablePtr(buf), (uint8_t) i, length);
        if (upload)
            tunnelNextUpstreamPayload(f.prev, f.application, buf);
        else
            tunnelPrevDownstreamPayload(f.next, f.carrier, buf);
        const bool refused = f.charge_limit && step > 0;
        if (f.charge_limit && ! step && i + 1 == count)
            twfRequire(! remaining && lineQueuedCost(f.application, upload).charge == kLinePayloadLimit,
                       "dispatcher did not charge all record storage");
        twfRequire((upload ? f.up_calls : f.down_calls) == calls &&
                       lineRunnableEventCount(f.application) == i + ! refused &&
                       lineCanStartWork(f.application, f.client) == ! refused,
                   "busy input entered early or crossed the dispatcher allowance");
    }
}

static void act(unsigned boundary)
{
    if (f.boundary != boundary)
        return;
    const unsigned action = f.action;
    f.action              = 0;
    if (action == kQueueAtLimit || action == kQueueOversized)
        queueAtLimit(boundary == 3, action == kQueueOversized);
    if (action == 1)
        sendApplication("nested", 6);
    if (action == 2)
        reply("early");
    if (action == kCloseApplication)
    {
        if (boundary == 1 || boundary == 3)
        {
            /* The transport sends Est, and the application owner closes from its Est callback. */
            f.boundary = 2;
            f.action   = action;
            tunnelPrevDownstreamEst(f.next, f.carrier);
        }
        else
            finishApplication();
    }
    if (action == kCloseTransport)
    {
        if (boundary == 2 || boundary == 4)
        {
            /* The application sends data, and the transport closes from its Payload callback. */
            f.boundary = 3;
            f.action   = action;
            sendApplication("nested", 6);
        }
        else
            finishTransport();
    }
    if (action == 5)
        reply("nested");
    if (action == 6)
        tunnelHoldPressure(f.next, f.carrier, true);
    if (action == 7 || action == 8)
    {
        const size_t initial = tunnelInputBytes(f.client, f.application, true);
        uint8_t chunk[513];
        memorySet(chunk, 'x', sizeof(chunk));
        buffer_pool_fit_t fit;
        twfRequire(bufferpoolQueryBestFit(lineGetBufferPool(f.application), sizeof(chunk), 64, &fit),
                   "nested transmit fixture geometry");
        const size_t count =
            min((size_t) 2048, kLinePayloadLimit / (fit.allocation_charge + tunnelQueuedEventSize())) - (action == 7);
        twfRequire(count <= kLinePayloadLimit / (fit.allocation_charge + tunnelQueuedEventSize()),
                   "queued writes no longer fit the dispatcher's Payload limit");
        f.queued_bytes     = count * sizeof(chunk);
        for (size_t i = 0; i < count; ++i)
            sendApplication(chunk, sizeof(chunk));
        twfRequire(lineCanStartWork(f.carrier, f.client) && lineRunnableEventCount(f.carrier) == count &&
                       tunnelInputBytes(f.client, f.application, true) == initial &&
                       lineQueuedCost(f.application, true).bytes == f.queued_bytes,
                   "queued writes changed the active transmit cursor");
    }
    if (action == 9)
    {
        const size_t initial = tunnelInputBytes(f.client, f.carrier, false);
        twfRequire(initial, "active receive cursor lost the next record");
        char body[601];
        memorySet(body, 'x', sizeof(body) - 1);
        body[sizeof(body) - 1] = '\0';
        buffer_pool_fit_t fit;
        twfRequire(bufferpoolQueryBestFit(lineGetBufferPool(f.carrier), sizeof(body), 64, &fit),
                   "nested receive fixture geometry");
        /* Bound both the allocation and the full encoded reply. */
        const size_t count = min(kLinePayloadLimit / (fit.allocation_charge + tunnelQueuedEventSize()),
                                 (size_t) (2 * kTunnelPayloadHandoffBytes) / 1024);
        f.queued_bytes     = count * (sizeof(body) - 1);
        for (size_t i = 0; i < count; ++i)
            reply(body);
        twfRequire(lineCanStartWork(f.carrier, f.client) && lineRunnableEventCount(f.carrier) == count &&
                       tunnelInputBytes(f.client, f.carrier, false) == initial,
                   "queued replies changed the active receive cursor");
    }

    if (action == 10 || action == 11)
    {
        const size_t retained = tunnelInputBytes(f.client, f.application, true);
        twfRequire(retained > 0 && retained < (2 * kTunnelPayloadHandoffBytes),
                   "active transmit suffix lost its charge");
        size_t remaining = (2 * kTunnelPayloadHandoffBytes) - retained + (action == 11);
        f.queued_bytes   = remaining;
        uint8_t *data    = memoryAllocate(remaining);
        memorySet(data, 'b', remaining);
        sendApplication(data, remaining);
        memoryFree(data);
        twfRequire(lineRunnableEventCount(f.carrier) == 1 && lineCanStartWork(f.carrier, f.client) &&
                       tunnelInputBytes(f.client, f.application, true) == retained,
                   "queued write changed the active transmit suffix");
    }
    if (action == 12)
    {
        f.queued_bytes = 20;
        for (unsigned i = 0; i < f.queued_bytes; ++i)
        {
            const size_t capacity  = i == 0 ? (2U << 20) : (256U << 10);
            sbuf_t      *oversized = twfTrackAcquired(sbufCreateWithPadding(capacity, 64));
            sbufSetLength(oversized, 1);
            sbufGetMutablePtr(oversized)[0] = 'x';
            tunnelNextUpstreamPayload(f.prev, f.application, oversized);
        }
        twfRequire(lineRunnableEventCount(f.carrier) == f.queued_bytes && lineCanStartWork(f.carrier, f.client),
                   "dispatcher rejected small writes in large allocations");
    }
    if (action == kInitEstWithPayload)
    {
        f.boundary = 2;
        f.action   = 1;
        tunnelDownstreamEst(f.client, f.carrier);
        vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
        twfRequire(ls->first_payload.started == f.udp && f.est_count == 0,
                   "queued Init or Est changed the first-payload deadline");
    }
    if (action == kInitQuiesce)
        twfRequire(wloopRequestQuiesce(f.env.loop), "fixture failed to request quiescence during next Init");
    if (action == kFinishDirectDuringTerminal)
    {
        twfRequire(! f.udp && boundary == 3, "direct terminal regression used the wrong callback");
        finishTransport();
        twfRequire(lineIsAlive(f.application) && ! lineCanStartWork(f.carrier, f.next) && f.finishes == 0 &&
                       f.transport_finishes == 0,
                   "terminal callback nested a reverse Finish or kept the transport active");
    }
}
static void ownerFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.application, "Finish used carrier at application owner");
    ++f.finishes;
}
static void nextFinish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.carrier, "transport Finish used application line");
    ++f.transport_finishes;
    f.up_size_at_finish = f.up_size;
}
static void pauseSignal(tunnel_t *t, line_t *l);
static void resumeSignal(tunnel_t *t, line_t *l);
static void nextInit(tunnel_t *t, line_t *l)
{
    static twf_flow_probe_t sink;
    if (tunnelCanSend(t, l, false))
        twfProbeFlow(&sink, t, l, false, pauseSignal, resumeSignal);
    discard t;
    ++f.init_count;
    if (f.carrier == NULL)
    {
        f.carrier = l;
        if (l != f.application)
            lineRef(l);
    }
    twfRequire(f.carrier == l, "queued Init changed its prepared carrier");
    twfRequire(lineGetWID(l) == fixture_wid, "carrier changed worker");
    if (f.udp)
    {
        vmessclient_lstate_t *application = lineGetState(f.application, f.client);
        vmessclient_lstate_t *carrier     = lineGetState(l, f.client);
        if (carrier->application_line != NULL)
            twfRequire(application->carrier_line == l && carrier->application_line == f.application,
                       "association links were not published before next Init");
        else
            twfRequire(carrier->request_sent && ! lineCanStartWork(l, f.client) && ! lineIsAlive(f.application),
                       "detached carrier lost prepared state before Init");
    }
    /* A downstream connector may replace this context synchronously. */
    addresscontextSetIpAddress(lineGetDestinationAddressContext(l), "192.0.2.10");
    addresscontextSetPort(lineGetDestinationAddressContext(l), 10000);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    act(1);
}
static void established(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(l == f.application, "Est exposed carrier");
    ++f.est_count;
    act(2);
}
static input_result_t payload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t    *buf      = inputTake(input);
    const bool upstream = t == f.next;
    if (upstream)
        f.last_wire_capacity = sbufGetTotalCapacityNoPadding(buf);
    twfRequire(l == (upstream ? f.carrier : f.application), "Payload used wrong exact line");
    twfRequire(! sbufIsSplice(buf) && sbufGetHeadroom(buf) >= 64, "output lacks ordinary storage/onward padding");
    size_t        *size    = upstream ? &f.up_size : &f.down_size;
    uint8_t       *capture = upstream ? f.up : f.down;
    const uint32_t count   = sbufGetLength(buf);
    twfRequire(count <= kCaptureSize - *size, "fixture capture limit");
    memoryCopy(capture + *size, sbufGetRawPtr(buf), count);
    *size += count;
    lineReuseBuffer(l, buf);
    if (upstream)
    {
        ++f.up_calls;
        act(3);
    }
    else
    {
        if (f.down_calls < ARRAY_SIZE(f.datagram_sizes))
            f.datagram_sizes[f.down_calls] = count;
        ++f.down_calls;
        act(4);
    }
    return kInputReady;
}
static void pauseSignal(tunnel_t *t, line_t *l)
{
    twfRequire(l == (t == f.prev ? f.application : f.carrier), "Pause mapped wrong line");
    ++f.pauses;
}
static void resumeSignal(tunnel_t *t, line_t *l)
{
    twfRequire(l == (t == f.prev ? f.application : f.carrier), "Resume mapped wrong line");
    ++f.resumes;
}
static cJSON *configuration(const char *security, bool udp)
{
    cJSON *settings = cJSON_CreateObject();
    cJSON_AddStringToObject(settings, "uuid", "5783a3e7-e373-51cd-8642-c83782b807c5");
    cJSON_AddStringToObject(settings, "address", "127.0.0.1");
    cJSON_AddNumberToObject(settings, "port", 443);
    cJSON_AddStringToObject(settings, "protocol", udp ? "udp" : "tcp");
    cJSON_AddStringToObject(settings, "security", security);
    return settings;
}
/* Queue independent application work in front of the new carrier.
 * Its Init and request must progress during that backlog. */
static input_result_t queueCarrier(tunnel_t *owner, line_t *application, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(application, trigger);
    for (unsigned i = 0; i < queued_before_init; ++i)
        tunnelDownstreamEst(owner, application);
    tunnelNextUpstreamInit(owner, application);
    vmessclient_lstate_t *app = lineGetState(application, f.client);
    f.carrier                 = app->carrier_line;
    twfRequire(f.carrier != NULL && ! lineTunnelIsAttached(f.carrier, f.next) && f.init_count == 0,
               "cross-line Init nested in the application frame");
    lineRef(f.carrier);
    const vmessclient_lstate_t *carrier = lineGetState(f.carrier, f.client);
    twfRequire(carrier->application_line == application && carrier->target_addr.port == 443,
               "Init submitted before association and target were ready");
    twfRequire(carrier->first_payload.timer != NULL, "queued Init delayed the first-payload deadline");
    if (initial_action == kInitStopBeforeCarrier)
    {
        wloopBeginQuiesce(f.env.loop);
        return kInputReady;
    }
    sendApplication("A", 1);
    sendApplication("BC", 2);
    finishApplication();
    twfRequire(carrier->request_sent && ! lineCanStartWork(f.carrier, f.client) && f.up_calls == 0,
               "queued carrier close lost startup state or reopened its timer");
    return kInputReady;
}

static void begin(cJSON *settings, bool udp)
{
    memoryZero(&f, sizeof(f));
    f.udp = udp;
    twfWorkerEnvSetupWithBufferSizes(&f.env, 131072, 512, 64, 8192, 131072);
    f.env.loop->status = WLOOP_STATUS_RUNNING;
    if (fixture_wid != 0)
    {
        GSTATE.workers_count         = 2;
        f.workers[0]                 = f.env.worker;
        f.workers[1]                 = f.env.worker;
        f.workers[1].wid             = fixture_wid;
        f.buffer_pools[0]            = f.env.pool; // Chain finalization visits both worker slots.
        f.buffer_pools[fixture_wid]  = f.env.pool;
        f.loops[fixture_wid]         = f.env.loop;
        f.env.loop->wid              = fixture_wid;
        GSTATE.workers               = f.workers;
        GSTATE.shortcut_buffer_pools = f.buffer_pools;
        GSTATE.shortcut_loops        = f.loops;
        testWorkerBindWID(fixture_wid);
    }
    f.node = nodeVmessClientGet();
    twfRequire(f.node.flags == kNodeFlagBlocksSplice && f.node.required_padding_left == 0 &&
                   f.node.layer_group == kNodeLayer4 && f.node.can_have_prev && f.node.can_have_next,
               "client metadata violates topology or ordinary-buffer contract");
    f.node.node_settings_json = settings;
    f.client                  = vmessclientTunnelCreate(&f.node);
    twfRequire(f.client != NULL, "valid configuration rejected");
    f.prev                = tunnelCreate(NULL, 0, 0);
    f.next                = tunnelCreate(NULL, 0, 0);
    tunnelBind(f.prev, f.client);
    tunnelBind(f.client, f.next);
    tunnel_t *path[]           = {f.prev, f.client, f.next};
    f.chain                    = twfChainCreateForWorkers(path, ARRAY_SIZE(path), false, getWorkersCount());
    f.application              = twfObservedLine(f.prev);
    address_context_t *context = lineGetDestinationAddressContext(f.application);
    if (initial_address != NULL && ! addresscontextSetIpAddress(context, initial_address))
        addresscontextDomainSet(context, initial_address, (uint8_t) strlen(initial_address));
    if (initial_port != 0)
        addresscontextSetPort(context, initial_port);
    addresscontextSetOnlyProtocol(context, udp ? IP_PROTO_UDP : IP_PROTO_TCP);
    if (initial_protocol == 1)
        context->proto_tcp = context->proto_udp = true;
    if (initial_protocol == 2)
        addresscontextSetOnlyProtocol(context, 0);
    addresscontextSetDestinationPinned(context, initial_pinned);
    f.prev->fnFinishD  = ownerFinish;
    f.next->fnFinishU  = nextFinish;
    f.next->fnInitU    = nextInit;
    f.prev->fnEstD     = established;
    f.prev->fnPayloadD = f.next->fnPayloadU = payload;
    f.boundary                              = 1;
    f.action                              = initial_action;
    if (initial_resolved_ip != NULL)
    {
        vmessclient_tstate_t *ts = tunnelGetState(f.client);
        ts->resolve_domains      = true;
        twfRequire(addresscontextIsDomain(context) && ipaddr_aton(initial_resolved_ip, &context->ip_address),
                   "invalid resolved destination fixture");
        context->domain_resolved = true;
        twfRequire(vmessclientDomainResolverPrepare(NULL, f.client, f.application, NULL),
                   "resolved destination refused before Init");
    }
    if (initial_action == kInitAdmissionClosed)
        wloopBeginQuiesce(f.env.loop);
    if (initial_action == kInitQueuedCarrier || initial_action == kInitStopBeforeCarrier)
    {
        f.prev->fnPayloadU = queueCarrier;
        tunnelUpstreamPayload(f.prev, f.application, bufferpoolGetSmallBuffer(lineGetBufferPool(f.application)));
        return;
    }
    tunnelNextUpstreamInit(f.prev, f.application);
    static twf_flow_probe_t source;
    twfProbeFlow(&source, f.prev, f.application, true, pauseSignal, resumeSignal);
}
static void end(void)
{
    if (lineIsAlive(f.application))
    {
        twfRequire(tunnelIsEnabledForLine(f.client, f.application), "VMess bypassed persistent codec");
        finishApplication();
    }
    if (f.carrier != NULL && f.carrier != f.application)
        twfReleaseObservedLine(f.carrier);
    twfReleaseObservedLine(f.application);
    twfRequire(twfComponentTimers(f.env.loop) == 0, "first-payload timer survives owner drain");
    vmessBodyDestroy(&f.response_encoder);
    twfChainDestroy(f.chain);
    f.client->onDestroy(f.client, wwLifecycleStartupRollback());
    tunnelDestroy(f.prev);
    tunnelDestroy(f.next);
    cJSON_Delete(f.node.node_settings_json);
    memoryFree(f.node.type);
    if (fixture_wid != 0)
    {
        tunnelDispatchQuiesce(&f.workers[fixture_wid]);
        tunnelDispatchDrain(&f.workers[fixture_wid]);
        GSTATE.workers_count         = 1;
        GSTATE.workers               = &f.env.worker;
        GSTATE.shortcut_buffer_pools = f.env.pool_shortcut;
        GSTATE.shortcut_loops        = f.env.loop_shortcut;
        f.env.loop->wid              = 0;
        testWorkerBindWID(0);
    }
    twfWorkerEnvTeardown(&f.env);
}
static void pump(unsigned milliseconds)
{
    uint64_t deadline = getHRTimeUs() + (uint64_t) milliseconds * 1000;
    do
    {
        discard wloopProcessEvents(f.env.loop, 1);
    } while (getHRTimeUs() < deadline);
}
static void expectTx(const void *expected, size_t length)
{
    readRequest();
    twfRequire(f.request.port == 443 && f.request.address_type == 1 && f.request.address_length == 4 &&
                   f.request.address[0] == 127 && f.request.address[3] == 1,
               "transport destination replacement corrupted final target");
    vmess_body_ctx_t decoder = {0};
    twfRequire(vmessBodyInit(&decoder,
                             f.request.key,
                             f.request.iv,
                             f.request.security,
                             f.request.options,
                             f.request.command,
                             false,
                             kVmessCounterWrap) == kWCryptoOk,
               "outgoing decoder initialization");
    size_t  cursor = f.request_size, used = 0;
    uint8_t output[65536];
    while (cursor < f.up_size)
    {
        size_t written = 0;
        bool   eof     = false;
        if (decoder.raw)
        {
            written = f.up_size - cursor;
            twfRequire(written == length && memoryCompare(f.up + cursor, expected, written) == 0,
                       "raw TX changed bytes");
            used += written;
            cursor += written;
            break;
        }
        const size_t prefix = vmessBodyLengthSize(&decoder);
        uint32_t     body   = 0;
        twfRequire(f.up_size - cursor >= prefix &&
                       vmessBodyLengthOpen(&decoder, f.up + cursor, prefix, &body) == kWCryptoOk,
                   "outgoing record length invalid");
        cursor += prefix;
        twfRequire(f.up_size - cursor >= body &&
                       vmessBodyOpen(&decoder, f.up + cursor, body, output, sizeof(output), &written, &eof) ==
                           kWCryptoOk,
                   "outgoing record failed authentication");
        twfRequire(written <= length - used && memoryCompare(output, (const uint8_t *) expected + used, written) == 0,
                   "outgoing records lost bytes or FIFO order");
        used += written;
        cursor += body;
        twfRequire(! eof || cursor == f.up_size, "outgoing data follows termination");
    }
    twfRequire(used == length, "outgoing byte count differs");
    vmessBodyDestroy(&decoder);
}

static void bootstrap(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(configuration("aes-128-gcm", udp), udp);
        twfRequire(f.up_size == 0 && f.init_count == 1, "Init emitted request");
        sendApplication("", 0);
        twfRequire(f.up_size == 0, "empty input emitted request");
        f.boundary = 3;
        f.action   = 2;
        sendApplication("first", 5);
        twfRequire(f.up_calls == 1 && f.down_size == 5 && memoryCompare(f.down, "early", 5) == 0,
                   "synchronous server response missed published session state");
        f.boundary = 2;
        f.action   = 1;
        tunnelDownstreamEst(f.client, f.carrier);
        tunnelDownstreamEst(f.client, f.carrier);
        twfRequire(f.est_count == (udp ? 1U : 2U), "transport Est repeats/mapping changed");
        expectTx("firstnested", 11);
        twfRequire(! lineIsAuthenticated(f.application) && ! lineIsAuthenticated(f.carrier),
                   "outbound UUID published an authenticated local peer");
        end();
    }
}
static void timing(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        twfSetCase("first-payload window expires without Est");
        cJSON *settings = configuration("aes-128-gcm", udp);
        cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 10);
        initial_action = 6; // Pause during next Init.
        begin(settings, udp);
        initial_action           = 0;
        vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
        twfRequire(ls->first_payload.timer != NULL && f.up_calls == 0, "live Init did not arm one idle timer");
        pump(25);
        twfRequire(udp ? f.up_size == 0 : f.up_size != 0, "idle header pressure semantics changed");
        tunnelReleaseInput(f.next, f.carrier, true);
        twfRequire(f.up_calls == 1 && f.est_count == 0, "idle request did not send exactly once without Est");
        readRequest();
        twfRequire(f.up_size == f.request_size, "idle request contains body");
        pump(30);
        twfRequire(lineIsAlive(f.application), "silent backend hit synthetic response deadline");
        reply("greeting");
        twfRequire(f.down_size == 8 && memoryCompare(f.down, "greeting", 8) == 0, "server-first greeting missing");
        end();

        twfSetCase("zero first-payload window sends immediately after next Init");
        settings = configuration("aes-128-gcm", udp);
        cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 0);
        begin(settings, udp);
        readRequest();
        twfRequire(f.up_calls == 1 && f.up_size == f.request_size && f.est_count == 0,
                   "zero timeout did not send one idle request without Est");
        end();

        twfSetCase("queued Est payload follows the zero-window request");
        settings = configuration("aes-128-gcm", udp);
        cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 0);
        initial_action = kInitEstWithPayload;
        begin(settings, udp);
        initial_action = 0;
        expectTx("nested", 6);
        twfRequire(f.up_calls == 2 && f.est_count == 1 && twfComponentTimers(f.env.loop) == 0,
                   "queued Est duplicated or delayed immediate request submission");
        end();

        twfSetCase("stop request during next Init permits final-turn idle output");
        settings = configuration("aes-128-gcm", udp);
        cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 0);
        initial_action = kInitQuiesce;
        begin(settings, udp);
        initial_action = 0;
        twfRequire(lineIsAlive(f.application) && f.up_calls == 1 && twfComponentTimers(f.env.loop) == 0 &&
                       wloopQuiesceRequested(f.env.loop) && ! wloopIsQuiescing(f.env.loop),
                   "pending stop request interrupted immediate output in the admitted turn");
        readRequest();
        twfRequire(f.up_size == f.request_size, "final-turn idle request contained unexpected body bytes");
        wloopQuiesceNormalWork(f.env.loop);
        end();
    }
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        for (unsigned immediate = 0; immediate < 2; ++immediate)
        {
            twfSetCase(immediate ? "quiescence refuses an immediate idle request"
                                 : "first-payload timer admission refusal closes the association");
            cJSON *settings = configuration("aes-128-gcm", udp);
            if (immediate)
                cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 0);
            initial_action = kInitAdmissionClosed;
            begin(settings, udp);
            initial_action = 0;
            twfRequire(! lineTunnelIsAttached(f.application, f.client), "closed admission allowed a new application");
            tunnelFailLine(f.prev, f.application);
            twfRequire(! lineIsAlive(f.application) && ! f.init_count && ! f.up_calls && ! f.finishes &&
                           ! f.transport_finishes && twfComponentTimers(f.env.loop) == 0,
                       "late Init stranded an association, timer or transport");
            end();
        }

        twfSetCase("first-payload rearm refusal closes the association");
        begin(configuration("aes-128-gcm", udp), udp);
        vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
        twfRequire(ls->first_payload.timer != NULL, "rearm refusal case did not arm a timer");
        wtimer_t      *timer    = ls->first_payload.timer;
        const uint64_t deadline = ls->first_payload.deadline_us;
        tunnelDownstreamEst(f.client, f.carrier);
        tunnelDownstreamEst(f.client, f.carrier);
        twfRequire(ls->first_payload.timer == timer && ls->first_payload.deadline_us == deadline,
                   "late or repeated Est rearmed the first-payload window");
        refuse_first_payload_reset = true;
        wtimerTestMakePendingOneShot(ls->first_payload.timer);
        discard wloopProcessEvents(f.env.loop, 0);
        refuse_first_payload_reset = false;
        twfRequire(! lineIsAlive(f.application) && f.up_calls == 0 && twfComponentTimers(f.env.loop) == 0,
                   "first-payload rearm refusal stranded the association");
        expectOnlyReason(kVmessClientReasonAdmissionRefused);
        end();
    }
    fixture_wid = 1;
    begin(configuration("aes-128-gcm", true), true);
    vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
    twfRequire(ls->first_payload.timer != NULL && ls->first_payload.timer->loop == f.env.loop &&
                   ls->first_payload.timer->loop->wid == 1,
               "timer uses wrong owner worker");
    end();
    fixture_wid = 0;
}
static void stopWorker(void)
{
    wloopBeginQuiesce(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    wloopQuiesceNormalWork(f.env.loop);
    atomicStoreExplicit(&f.env.worker.lifecycle, kWorkerLifecycleDrainRequested, memory_order_release);
    tunnelDispatchDrain(&f.env.worker);
    if (lineCanStartWork(f.application, f.prev))
        finishApplication();
    twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && twfComponentTimers(f.env.loop) == 0,
               "owner drain retained an application, a carrier or a timer");
}

static void queuedCarrierStartup(void)
{
    const unsigned counts[] = {
        kTunnelDispatchQuantum - 1, kTunnelDispatchQuantum, kTunnelDispatchQuantum + 1, 4 * kTunnelDispatchQuantum + 1};
    for (size_t i = 0; i < ARRAY_SIZE(counts); ++i)
    {
        queued_before_init = counts[i];
        initial_action     = kInitQueuedCarrier;
        begin(configuration("aes-128-gcm", true), true);
        initial_action = 0;
        twfRequire(f.init_count == 1 && f.up_calls == 3,
                   "application backlog stranded carrier startup or its last write");
        for (unsigned turn = 0; turn <= counts[i] / kTunnelDispatchQuantum + 2 &&
                                (lineIsAlive(f.application) || lineIsAlive(f.carrier) ||
                                 lineRunnableEventCount(f.application) || lineRunnableEventCount(f.carrier));
             ++turn)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier), "queued close stranded an association");
        twfRequire(f.init_count == 1 && f.up_calls == 3 && f.finishes == 0 && f.transport_finishes == 1 &&
                       f.up_size_at_finish == f.up_size,
                   "queued Init, body or final record order changed");
        expectTx("ABC", 3);
        expectOnlyReason(kVmessClientReasonNormalClose);
        end();
    }
    queued_before_init = kTunnelDispatchQuantum;
    initial_action     = kInitStopBeforeCarrier;
    begin(configuration("aes-128-gcm", true), true);
    initial_action = 0;
    stopWorker();
    twfRequire(f.init_count == 0 && f.up_calls == 0 && f.transport_finishes == 0,
               "Stop delivered an uninitialized transport callback");
    end();
}

static input_result_t queueCarrierPressure(tunnel_t *owner, line_t *application, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(application, trigger);
    discard owner;
    discard application;
    for (unsigned i = 0; i < 3 * kTunnelDispatchQuantum; ++i)
        tunnelPrevDownstreamEst(f.next, f.carrier);
    tunnelHoldPressure(f.next, f.carrier, true);
    return kInputReady;
}

static void queuedCarrierTimer(void)
{
    twfSetCase("expired UDP application suppresses the carrier idle header before the closing sweep");
    twfSetTimeMS(twfRealTimeMS());
    cJSON *settings = configuration("aes-128-gcm", true);
    cJSON_AddNumberToObject(settings, "first-payload-timeout-ms", 1);
    begin(settings, true);
    twfExpireProxyInput(f.prev, f.client, f.application, true);
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0 && ! f.up_calls && ! f.transport_finishes &&
                   f.application->aborting && f.carrier->aborting && ! lineIsAlive(f.application) &&
                   ! lineIsAlive(f.carrier),
               "idle timer sent a request or left an expired UDP association alive");
    end();
    twfSetTimeMS(0);

    for (unsigned stop = 0; stop < 2; ++stop)
    {
        begin(configuration("aes-128-gcm", true), true);
        f.prev->fnPayloadU = queueCarrierPressure;
        tunnelUpstreamPayload(f.prev, f.application, bufferpoolGetSmallBuffer(lineGetBufferPool(f.application)));
        vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
        twfRequire(lineRunnableEventCount(f.carrier) > kTunnelDispatchQuantum &&
                       tunnelConsumerPaused(f.client, f.carrier, true),
                   "carrier pressure did not wait beyond the worker turn");
        ls->first_payload.deadline_us = getHRTimeUs() - 1;
        wtimerTestMakePendingOneShot(ls->first_payload.timer);
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(firstPayloadWindowIsDue(&ls->first_payload) &&
                       tunnelNotifyPending(f.client, f.carrier, true, kNotifyPressure) && f.up_calls == 0,
                   "timer did not retain the idle request behind pressure");
        if (stop)
            stopWorker();
        else
        {
            for (unsigned turn = 0; turn < 6; ++turn)
                discard wloopProcessEvents(f.env.loop, 0);
            twfRequire(f.est_count == 1 && f.pauses == 1 && f.up_calls == 0 &&
                           firstPayloadWindowIsDue(&ls->first_payload),
                       "idle header overtook queued pressure or lost the elapsed timer");
            tunnelReleaseInput(f.next, f.carrier, true);
            twfRequire(f.up_calls == 1 && ! firstPayloadWindowIsDue(&ls->first_payload),
                       "carrier failed to deliver the due idle header once");
        }
        end();
    }
}

static input_result_t queueWireBatch(tunnel_t *owner, line_t *application, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(application, trigger);
    discard owner;
    discard application;
    sbuf_t *batch = f.wire_batch;
    f.wire_batch  = NULL;
    tunnelPrevDownstreamPayload(f.next, f.carrier, batch);
    twfRequire(f.down_calls == 0, "wire callback entered the borrowed line synchronously");
    return kInputReady;
}

static void coalescedUdp(void)
{
    enum
    {
        kRecords = 4097
    };
    for (unsigned close = 0; close < 3; ++close)
    {
        begin(configuration("none", true), true);
        sendApplication("Q", 1);
        const size_t capacity = VMESS_RESPONSE_HEADER_SIZE + kRecords * 128;
        uint8_t     *wire     = memoryAllocate(capacity);
        size_t       used     = 0;
        for (unsigned i = 0; i < kRecords; ++i)
        {
            const uint8_t sequence = (uint8_t) i;
            used += response(wire + used, capacity - used, &sequence, 1, false);
        }
        f.wire_batch = bytes(f.carrier, wire, used);
        memoryFree(wire);
        f.prev->fnPayloadU = queueWireBatch;
        tunnelUpstreamPayload(f.prev, f.application, bufferpoolGetSmallBuffer(lineGetBufferPool(f.application)));
        twfRequire(lineCanStartWork(f.application, f.client) && f.down_calls > 0 &&
                       f.down_calls <= kTunnelDispatchQuantum && lineInputCost(f.carrier, false).bytes != 0,
                   "wire batch missed its first yield or lost its retained suffix");
        if (close == 2)
            stopWorker();
        else
        {
            if (close == 1)
            {
                /* Let the last queued application delivery finish. The
                 * next callback will run from the independent input wake. */
                discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(tunnelInputAwaitingResume(f.client, f.carrier, false) &&
                               tunnelInputHasItem(f.client, f.carrier, false),
                           "wire suffix did not survive its first dispatch turn");
                f.boundary = 4;
                f.action   = kCloseApplication;
            }
            else
                reply("T");
            for (unsigned turn = 0; turn < kRecords / kTunnelDispatchQuantum + 8 && lineIsAlive(f.application) &&
                                    f.down_calls < kRecords + 1;
                 ++turn)
                discard wloopProcessEvents(f.env.loop, 0);
            if (close)
                twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && f.transport_finishes == 1,
                           "application loss during replay stranded the wire suffix");
            else
            {
                twfRequire(f.down_calls == kRecords + 1 && f.down_size == f.down_calls && f.down[kRecords] == 'T',
                           "a later read overtook the coalesced datagrams");
                for (unsigned i = 0; i < kRecords; ++i)
                    twfRequire(f.down[i] == (uint8_t) i, "coalesced datagram order changed");
                const buffer_budget_cost_t usage = lineInputCost(f.carrier, false);
                twfRequire(usage.bytes == 0 && usage.charge == 0, "reader retained a drained suffix");
            }
        }
        end();
    }
}

static void udpTailAtCapacity(void)
{
    enum
    {
        kBodyAtFinish,
        kEofAtFinish,
        kEofOnRetry
    };
    for (unsigned mode = kBodyAtFinish; mode <= kEofOnRetry; ++mode)
    {
        const bool eof      = mode != kBodyAtFinish;
        cJSON     *settings = configuration(eof ? "none" : "aes-128-gcm", true);
        cJSON_AddBoolToObject(settings, "authenticated-length", ! eof);
        begin(settings, true);
        sendApplication("Q", 1);
        tunnelHoldDownstreamInput(f.prev, f.application);
        uint8_t wire[VMESS_RESPONSE_HEADER_SIZE + (kVmessClientUdpBurst + 1) * 128];
        size_t  used = 0;
        for (unsigned i = 0; i < kVmessClientUdpBurst; ++i)
            used += response(wire + used, sizeof(wire) - used, "X", 1, false);
        const size_t last   = response(wire + used, sizeof(wire) - used, eof ? NULL : "Y", ! eof, eof);
        const size_t prefix = vmessBodyLengthSize(&f.response_encoder);
        const size_t tail   = eof ? 1 : prefix;
        sendWire(wire, used + tail);
        const vmessclient_lstate_t *carrier = lineGetState(f.carrier, f.client);
        twfRequire(lineQueuedPayloadCount(f.application, false) == kVmessClientUdpBurst &&
                       ! tunnelInputAwaitingResume(f.client, f.carrier, false) &&
                       ! tunnelNotifyPending(f.client, f.application, false, kNotifyCapacity) &&
                       carrier->input_crypto.pending == ! eof &&
                       tunnelInputBytes(f.client, f.carrier, false) == (eof ? 1U : 0U),
                   "partial length or missing body waited for UDP capacity");
        sendWire(wire + used + tail, last - tail);
        twfRequire(tunnelInputAwaitingResume(f.client, f.carrier, false) &&
                       tunnelNotifyPending(f.client, f.application, false, kNotifyCapacity) &&
                       carrier->input_crypto.pending && tunnelInputBytes(f.client, f.carrier, false) == last - prefix &&
                       ! f.down_calls,
                   "complete record did not preserve its pending body through the application hold");
        if (mode != kEofOnRetry)
        {
            finishTransport();
            twfRequire(tunnelFinishIsDeferred(f.client, f.carrier), "transport Finish skipped pending UDP input");
        }
        tunnelReleaseDownstreamInput(f.prev, f.application);
        for (unsigned i = 0; i < 16 && lineIsAlive(f.application); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && ! f.carrier->aborting &&
                       f.down_calls == kVmessClientUdpBurst + (eof ? 0U : 1U) && f.down_size == f.down_calls &&
                       f.down[f.down_size - 1] == (eof ? 'X' : 'Y') && ! lineInputCost(f.carrier, false).charge,
                   "UDP drain lost the pending body or misread a zero-body EOF");
        const vmessclient_tstate_t *ts = tunnelGetState(f.client);
        twfRequire(atomicLoadU64Relaxed(&ts->stats.rx_records) == kVmessClientUdpBurst + 1 &&
                       atomicLoadU64Relaxed(&ts->stats.rx_wire_bytes) == used + last,
                   "UDP retry changed wire or record accounting");
        end();
    }
}

static void modesAndSplits(void)
{
    const char *names[] = {"aes-128-gcm", "chacha20-poly1305", "none", "zero"};
    for (size_t mode = 0; mode < ARRAY_SIZE(names); ++mode)
        for (unsigned udp = 0; udp < (mode == 3 ? 1U : 2U); ++udp)
            for (size_t split = 0; split <= VMESS_RESPONSE_HEADER_SIZE; ++split)
            {
                begin(configuration(names[mode], udp), udp);
                sendApplication("A", 1);
                uint8_t wire[1024];
                size_t  size = response(wire, sizeof(wire), "one", 3, false);
                size += response(wire + size, sizeof(wire) - size, "two", 3, false);
                sendWire(wire, split);
                twfRequire(f.down_size == 0, "partial response header released application bytes");
                for (size_t i = split; i < size; ++i)
                    sendWire(wire + i, 1);
                twfRequire(f.down_size == 6 && memoryCompare(f.down, "onetwo", 6) == 0,
                           "split response lost coalesced records");
                if (udp)
                    twfRequire(f.down_calls == 2 && f.datagram_sizes[0] == 3 && f.datagram_sizes[1] == 3,
                               "UDP record boundaries changed");
                end();
            }
}
static void reentryAndPressure(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(configuration("aes-128-gcm", udp), udp);
        tunnelHoldPressure(f.next, f.carrier, true);
        tunnelHoldPressure(f.next, f.carrier, true);
        sendApplication("A", 1);
        f.boundary = 3;
        f.action   = 1;
        sendApplication("B", 1);
        expectTx("ABnested", 8);
        tunnelReleaseInput(f.next, f.carrier, true);
        tunnelReleaseInput(f.next, f.carrier, true);
        if (! udp)
            twfRequire(f.pauses == 1 && f.resumes == 1, "direct TCP lost a pressure change");
        f.boundary = 4;
        f.action   = 5;
        reply("outer");
        twfRequire(f.down_size == 11 && memoryCompare(f.down, "outernested", 11) == 0,
                   "nested RX overtook active input");
        f.boundary = 4;
        f.action   = 6;
        uint8_t wire[1024];
        size_t  size = response(wire, sizeof(wire), "one", 3, false);
        size += response(wire + size, sizeof(wire) - size, "two", 3, false);
        sendWire(wire, size);
        twfRequire(f.down_size == 17 && memoryCompare(f.down + 11, "onetwo", 6) == 0,
                   "Pause stranded a complete admitted batch");
        end();
    }
    for (unsigned action = 7; action <= 9; ++action)
    {
        begin(configuration("none", false), false);
        f.boundary = action == 9 ? 4 : 3;
        f.action   = action;
        /* Both queued batches fit alongside the active direct input. */
        uint8_t active[MEDIUM_BUFFER_SIZE_RAM_HIGH + 1U];
        memorySet(active, 'a', sizeof(active));
        sendApplication(active, sizeof(active));
        if (action == 9)
        {
            uint8_t wire[1024];
            size_t  size = response(wire, sizeof(wire), "start", 5, false);
            size += response(wire + size, sizeof(wire) - size, "tail", 4, false);
            sendWire(wire, size);
        }
        const size_t turns = lineRunnableEventCount(f.application) / kTunnelDispatchQuantum + 2;
        for (size_t i = 0; i < turns && lineRunnableEventCount(f.application); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(! lineRunnableEventCount(f.application) && lineIsAlive(f.application) && f.queued_bytes > 0,
                   "VMess did not settle the queued writes");
        const vmessclient_tstate_t *ts = tunnelGetState(f.client);
        if (action == 9)
            twfRequire(f.down_size == 9 + f.queued_bytes && memoryCompare(f.down, "starttail", 9) == 0,
                       "queued replies overtook or replaced the active record");
        else
            twfRequire(atomicLoadU64Relaxed(&ts->stats.tx_application_bytes) == sizeof(active) + f.queued_bytes,
                       "VMess lost a queued transmit fragment");
        end();
    }
}
static void closeAndMalformed(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(configuration("aes-128-gcm", udp), udp);
        sendWire("early", 5);
        twfRequire(! lineIsAlive(f.application) && f.up_calls == 0 && f.down_calls == 0,
                   "client accepted wire input before sending a request");
        expectOnlyReason(kVmessClientReasonMalformedHeader);
        end();
    }
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned boundary = 1; boundary <= 4; ++boundary)
            for (unsigned action = kCloseApplication; action <= kCloseTransport; ++action)
            {
                initial_action = boundary == 1 ? action : 0;
                begin(configuration("aes-128-gcm", udp), udp);
                initial_action = 0;
                if (boundary != 1)
                {
                    f.boundary = boundary;
                    f.action   = action;
                    if (boundary == 2)
                        tunnelPrevDownstreamEst(f.next, f.carrier);
                    else
                    {
                        sendApplication("A", 1);
                        if (boundary == 4)
                            reply("B");
                    }
                }
                twfRequire(! lineIsAlive(f.application), "nested closure failed to reach source owner");
                if (udp)
                    twfRequire(! lineIsAlive(f.carrier), "nested Finish left owned carrier alive");
                twfRequire(f.finishes == (unsigned) (action == kCloseTransport) &&
                               f.transport_finishes == (unsigned) (action == kCloseApplication),
                           "nested Finish notified the wrong side");
                end();
            }
    for (unsigned corruption = 0; corruption < 3; ++corruption)
    {
        begin(configuration("aes-128-gcm", false), false);
        sendApplication("A", 1);
        uint8_t wire[1024];
        size_t  size = response(wire, sizeof(wire), "B", 1, false);
        if (corruption == 0)
            wire[17] ^= 1;
        if (corruption == 1)
            wire[VMESS_RESPONSE_HEADER_SIZE - 1] ^= 1;
        if (corruption == 2)
            twfRequire(vmessResponseHeaderSeal(
                           f.response_key, f.response_iv, (uint8_t) (f.request.response + 1), wire) == kWCryptoOk,
                       "wrong marker seal failed");
        sendWire(wire, size);
        twfRequire(! lineIsAlive(f.application) && f.down_size == 0, "invalid authenticated response accepted");
        end();
    }
    begin(configuration("aes-128-gcm", true), true);
    sendApplication("A", 1);
    uint8_t wire[1024];
    size_t  size = response(wire, sizeof(wire), NULL, 0, true);
    sendWire(wire, size);
    twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier) && f.down_calls == 0,
               "authenticated EOF became datagram or failed owner teardown");
    expectOnlyReason(kVmessClientReasonNormalClose);
    end();
    begin(configuration("aes-128-gcm", false), false);
    finishApplication();
    twfRequire(f.up_size == 0, "Finish created request");
    end();
}

static void tcpResponseAtTransportFinish(void)
{
    /* With padding disabled the second record has a fixed size. End the
     * transport at each byte, including just after the complete length. */
    for (unsigned authenticated = 0; authenticated < 2; ++authenticated)
        for (size_t take = 0;; ++take)
        {
            cJSON *settings = configuration("aes-128-gcm", false);
            cJSON_AddBoolToObject(settings, "global-padding", false);
            cJSON_AddBoolToObject(settings, "authenticated-length", authenticated != 0);
            begin(settings, false);
            sendApplication("q", 1);
            uint8_t      wire[512];
            const size_t first  = response(wire, sizeof(wire), "A", 1, false);
            const size_t second = response(wire + first, sizeof(wire) - first, "BCD", 3, false);
            const size_t prefix = vmessBodyLengthSize(&f.response_encoder);
            twfRequire(prefix == (authenticated ? 18U : 2U) && take <= second, "unexpected response record size");
            const bool   partial  = take != 0 && take < second;
            const size_t expected = take == second ? 4 : 1;
            sendWire(wire, first + take);
            twfRequire(lineIsAlive(f.application), "client closed before transport Finish");
            const size_t sent = f.up_size;
            finishTransport();
            twfRequire(! lineIsAlive(f.application) && f.application->aborting == partial &&
                           f.finishes == (unsigned) ! partial && ! f.transport_finishes && f.up_size == sent,
                       "TCP response ended incorrectly at a record boundary or inside a record");
            twfRequire(f.down_size == expected && memoryCompare(f.down, "ABCD", expected) == 0,
                       "client lost a complete record or delivered an incomplete one");
            expectOnlyReason(! partial       ? kVmessClientReasonNormalClose
                             : take < prefix ? kVmessClientReasonLengthFailure
                                             : kVmessClientReasonBodyFailure);
            end();
            if (take == second)
                break;
        }
}

static void destinations(void)
{
    const char *addresses[] = {"198.51.100.23", "2001:db8::1234", "target.example.test"};
    for (size_t i = 0; i < ARRAY_SIZE(addresses); ++i)
        for (unsigned udp = 0; udp < 2; ++udp)
        {
            cJSON *settings = configuration("aes-128-gcm", udp);
            cJSON_ReplaceItemInObjectCaseSensitive(settings, "address", cJSON_CreateString("dest_context->address"));
            cJSON_ReplaceItemInObjectCaseSensitive(settings, "port", cJSON_CreateString("dest_context->port"));
            cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
            initial_address = addresses[i];
            initial_port    = 1234;
            begin(settings, udp);
            sendApplication("A", 1);
            readRequest();
            twfRequire(f.request.port == 1234 && f.request.address_type == (i == 0   ? 1
                                                                            : i == 1 ? 3
                                                                                     : 2),
                       "context target changed after transport Init");
            if (i == 2)
                twfRequire(f.request.address_length == strlen(addresses[i]) &&
                               memoryCompare(f.request.address, addresses[i], strlen(addresses[i])) == 0,
                           "domain target corrupted");
            end();
        }
    initial_address = NULL;
    initial_port    = 0;
    for (unsigned field = 0; field < 2; ++field)
    {
        cJSON *settings = configuration("aes-128-gcm", false);
        cJSON_ReplaceItemInObjectCaseSensitive(
            settings,
            field ? "port" : "address",
            cJSON_CreateString(field ? "dest_context->port" : "dest_context->address"));
        begin(settings, false);
        twfRequire(! lineIsAlive(f.application) && f.init_count == 0 && f.up_size == 0,
                   "missing context opened transport");
        end();
    }
    for (unsigned protocol = 1; protocol <= 2; ++protocol)
    {
        cJSON *settings = configuration("aes-128-gcm", false);
        cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
        initial_protocol = protocol;
        begin(settings, false);
        if (protocol == 1)
        {
            sendApplication("A", 1);
            readRequest();
            twfRequire(f.request.command == 1, "a flexible offer did not select TCP");
        }
        else
        {
            twfRequire(! lineIsAlive(f.application) && f.init_count == 0, "missing offer initialized a carrier");
        }
        end();
    }
    initial_protocol = 0;
    cJSON *settings  = configuration("zero", false);
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
    begin(settings, true);
    twfRequire(! lineIsAlive(f.application) && f.init_count == 0, "dynamic UDP zero silently downgraded");
    end();
    settings = configuration("none", false);
    cJSON_AddBoolToObject(settings, "global-padding", true);
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
    begin(settings, false);
    twfRequire(! lineIsAlive(f.application) && f.init_count == 0, "dynamic mode skipped final command validation");
    end();
    for (unsigned flexible = 0; flexible < 2; ++flexible)
    {
        settings = configuration("none", true);
        cJSON_AddBoolToObject(settings, "global-padding", true);
        cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
        initial_protocol = flexible;
        begin(settings, true);
        twfRequire(f.node.layer_group_prev_node == kNodeLayer4Datagram && f.init_count == 1 &&
                       addresscontextClassifyTransport(lineGetDestinationAddressContext(f.application)) ==
                           kAddressContextTransportUdp,
                   "UDP-only framing did not accept and commit the offered UDP transport");
        sendApplication("U", 1);
        readRequest();
        twfRequire(f.request.command == 2, "UDP-only framing emitted a TCP request");
        end();
    }
    initial_protocol = 0;

    initial_pinned  = true;
    initial_address = "127.0.0.2";
    initial_port    = 5353;
    begin(configuration("aes-128-gcm", false), true);
    sendApplication("P", 1);
    readRequest();
    twfRequire(f.request.command == 2 && f.request.port == initial_port,
               "the fixed TCP setting overrode a supported pinned UDP target");
    end();
    begin(configuration("zero", false), true);
    twfRequire(! lineIsAlive(f.application) && f.init_count == 0, "a pinned UDP target bypassed TCP-only framing");
    end();
    initial_pinned  = false;
    initial_address = NULL;
    initial_port    = 0;
}

static void reservedPacketAddressTarget(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned dynamic = 0; dynamic < 2; ++dynamic)
        {
            cJSON *settings = configuration("aes-128-gcm", udp);
            cJSON_ReplaceItemInObjectCaseSensitive(
                settings, "address", cJSON_CreateString(dynamic ? "dest_context->address" : VMESS_PACKETADDR_DOMAIN));
            initial_address = dynamic ? VMESS_PACKETADDR_DOMAIN : NULL;
            begin(settings, udp);
            twfRequire(! lineIsAlive(f.application) && f.init_count == 0 && f.up_size == 0,
                       "reserved packetaddr domain opened an ordinary transport");
            end();
        }
    initial_address = NULL;

    /* The resolver calls its prepare hook before scheduling DNS. Exercise that
     * boundary directly without a resolver or any network dependency. */
    cJSON *settings = configuration("aes-128-gcm", false);
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "address", cJSON_CreateString("dest_context->address"));
    initial_address = "127.0.0.1";
    begin(settings, false);
    initial_address          = NULL;
    vmessclient_tstate_t *ts = tunnelGetState(f.client);
    ts->resolve_domains      = true;
    addresscontextDomainSet(
        lineGetDestinationAddressContext(f.application), VMESS_PACKETADDR_DOMAIN, sizeof(VMESS_PACKETADDR_DOMAIN) - 1);
    twfRequire(! vmessclientDomainResolverPrepare(NULL, f.client, f.application, NULL),
               "reserved packetaddr domain passed the DNS prepare boundary");
    end();
}

static void recordBufferSizing(void)
{
    begin(configuration("aes-128-gcm", false), false);
    /* Each output fits the small tier exactly with a 2-byte length, a tag
     * and maximum padding. Only the first needs space for a request. */
    const size_t small    = bufferpoolGetSmallBufferSize(f.env.pool);
    const size_t overhead = 2 + 16 + 63;
    twfRequire(small > VMESS_REQUEST_WIRE_MAX + overhead, "fixture needs room for a combined request");
    const size_t first  = small - VMESS_REQUEST_WIRE_MAX - overhead;
    const size_t second = small - overhead;
    uint8_t     *data   = memoryAllocateZero(first + second);
    sendApplication(data, first);
    twfRequire(f.last_wire_capacity == small, "combined request overallocated the length prefix");
    sendApplication(data + first, second);
    twfRequire(f.last_wire_capacity == small, "ordinary record overallocated the length prefix");
    expectTx(data, first + second);
    memoryFree(data);
    end();
}

static void frameBoundaries(void)
{
    const char   *names[]   = {"aes-128-gcm", "chacha20-poly1305", "none"};
    const uint8_t modes[]   = {VMESS_SECURITY_AES128_GCM, VMESS_SECURITY_CHACHA20_POLY1305, VMESS_SECURITY_NONE};
    const uint8_t options[] = {1, 5, 13, 17, 21, 29};
    for (size_t mode = 0; mode < ARRAY_SIZE(names); ++mode)
        for (size_t o = 0; o < ARRAY_SIZE(options); ++o)
        {
            if (mode == 2 && o >= 3)
                continue;
            cJSON *settings = configuration(names[mode], true);
            cJSON_AddBoolToObject(settings, "chunk-masking", (options[o] & VMESS_OPTION_MASK) != 0);
            cJSON_AddBoolToObject(settings, "global-padding", (options[o] & VMESS_OPTION_PADDING) != 0);
            cJSON_AddBoolToObject(settings, "authenticated-length", (options[o] & VMESS_OPTION_AUTH_LENGTH) != 0);
            begin(settings, true);
            size_t           maximum  = vmessBodyMaxPlaintext(modes[mode], options[o]);
            uint8_t         *data     = memoryAllocate(maximum + 1);
            memorySet(data, 'z', maximum + 1);
            sendApplication(data, maximum + 1);
            sendApplication(data, 0);
            twfRequire(f.up_size == 0 && lineIsAlive(f.application),
                       "ineligible UDP input triggered request or closed association");
            sendApplication(data, maximum);
            expectTx(data, maximum);
            twfRequire(f.up_calls == 1 && f.request.options == options[o],
                       "maximum UDP split or framing controls ignored");
            uint8_t *wire   = memoryAllocate(maximum + 512);
            size_t   length = response(wire, maximum + 512, data, maximum, false);
            sendWire(wire, length);
            twfRequire(f.down_calls == 1 && f.down_size == maximum && memoryCompare(f.down, data, maximum) == 0,
                       "maximum UDP response did not remain one datagram");
            memoryFree(wire);
            memoryFree(data);
            end();
        }
    cJSON *strict_settings = configuration("aes-128-gcm", false);
    cJSON_AddStringToObject(strict_settings, "encrypted-counter-policy", "strict");
    begin(strict_settings, false);
    sendApplication("A", 1);
    vmessclient_lstate_t *ls  = lineGetState(f.carrier, f.client);
    ls->output_crypto.counter = UINT16_MAX - 1;
    sendApplication("B", 1);
    twfRequire(lineIsAlive(f.application) && ls->output_crypto.counter == UINT16_MAX, "last data nonce refused");
    sendApplication("C", 1);
    twfRequire(! lineIsAlive(f.application) && f.up_calls == 3, "nonce exhaustion wrapped or omitted bounded EOF");
    end();
}

static void terminalReentry(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
    {
        begin(configuration("aes-128-gcm", udp), udp);
        sendApplication("A", 1);
        f.boundary = 3;
        f.action   = kCloseTransport;
        finishApplication();
        twfRequire(f.up_calls == 2, "terminal callback did not receive the final record");
        twfRequire(f.finishes == 0 && f.transport_finishes == 0,
                   "terminal reentry reflected Finish toward a closed side");
        expectTx("A", 1);
        end();
    }
}

static void directTerminalFinishPostcondition(void)
{
    cJSON *settings = configuration("aes-128-gcm", false);
    cJSON_AddStringToObject(settings, "encrypted-counter-policy", "strict");
    begin(settings, false);
    sendApplication("A", 1);
    vmessclient_lstate_t *state  = lineGetState(f.carrier, f.client);
    state->output_crypto.counter = UINT16_MAX;
    f.boundary                   = 3;
    f.action                     = kFinishDirectDuringTerminal;
    sendApplication("B", 1); /* Strict exhaustion initiates close and final protocol output. */
    twfRequire(! lineIsAlive(f.application) && f.up_calls == 2 && f.finishes == 1 && f.transport_finishes == 0,
               "outer direct close duplicated a nested terminal notification");
    end();
}

static void retainedBytesAndAllocation(void)
{
    for (unsigned action = 10; action <= 12; ++action)
    {
        begin(configuration("none", false), false);
        f.boundary      = 3;
        f.action        = action;
        size_t   length = action == 12 ? 32768 : (2 * kTunnelPayloadHandoffBytes);
        uint8_t *data   = memoryAllocate(length);
        memorySet(data, 'a', length);
        sendApplication(data, length);
        memoryFree(data);
        for (unsigned i = 0; i < 32 && wloopDeferPending(&f.env.worker.dispatch.wake); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        const vmessclient_tstate_t *ts = tunnelGetState(f.client);
        twfRequire(lineIsAlive(f.application) && f.queued_bytes > 0 &&
                       atomicLoadU64Relaxed(&ts->stats.tx_application_bytes) == length + f.queued_bytes,
                   "VMess lost queued writes behind an active transmit suffix");
        twfRequire(! lineInputCost(f.application, true).charge, "drained transmit suffix retained storage");
        end();
    }
}

static void busyInputLimits(void)
{
    for (unsigned upload = 0; upload != 2; ++upload)
    {
        for (unsigned charge = 0; charge != 2; ++charge)
            for (int step = -1; step <= 1; ++step)
            {
                begin(configuration("zero", false), false);
                sendApplication("A", 1);
                reply("B");
                const size_t before = upload ? f.up_size : f.down_size;
                f.boundary          = upload ? 3 : 4;
                f.action            = kQueueAtLimit;
                f.charge_limit      = charge;
                f.limit_step        = step;
                if (upload)
                    sendApplication("C", 1);
                else
                    sendWire("C", 1);
                for (unsigned turn = 0; turn <= 1024 / kTunnelDispatchQuantum && lineRunnableEventCount(f.application);
                     ++turn)
                    discard wloopProcessEvents(f.env.loop, 0);
                twfRequire(! lineRunnableEventCount(f.application) &&
                               lineIsAlive(f.application) == (! charge || step <= 0),
                           "VMess did not settle busy input");
                if (charge && step > 0)
                {
                    twfRequire(f.application->aborting && ! f.finishes && ! f.transport_finishes &&
                                   (upload ? f.up_size : f.down_size) == before + 1,
                               "dispatcher overflow delivered part of the canceled batch or sent Finish");
                    end();
                    continue;
                }
                const uint8_t *out      = (upload ? f.up : f.down) + before;
                const size_t   accepted = charge ? 1024 * 1024 : (2 * kTunnelPayloadHandoffBytes) + step;
                twfRequire((upload ? f.up_size : f.down_size) == before + 1 + accepted && *out == 'C',
                           "VMess lost the original write or a queued fragment");
                for (size_t i = 0; i < accepted; ++i)
                    twfRequire(out[1 + i] == (uint8_t) (charge ? i / 1024 : i >= (2 * kTunnelPayloadHandoffBytes) / 2),
                               "VMess queued input changed order across a yield");
                end();
            }
        begin(configuration("zero", false), false);
        sendApplication("A", 1);
        reply("B");
        const size_t before = upload ? f.up_size : f.down_size;
        f.boundary = upload ? 3 : 4;
        f.action   = kQueueOversized;
        if (upload)
            sendApplication("C", 1);
        else
            sendWire("C", 1);
        for (unsigned i = 0; i < 32 && wloopDeferPending(&f.env.worker.dispatch.wake); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(lineIsAlive(f.application) &&
                       (upload ? f.up_size : f.down_size) == before + 2 * kTunnelPayloadHandoffBytes + 2 &&
                       (upload ? f.up : f.down)[before] == 'C',
                   "VMess lost a large queued stream or let it overtake its predecessor");
        end();

        /* Large direct and queued streams both advance in bounded turns. */
        begin(configuration("zero", false), false);
        sendApplication("A", 1);
        reply("B");
        const size_t start  = upload ? f.up_size : f.down_size;
        const size_t length = (2 * kTunnelPayloadHandoffBytes) + 1;
        uint8_t     *input  = memoryAllocateZero(length);
        if (upload)
            sendApplication(input, length);
        else
            sendWire(input, length);
        memoryFree(input);
        for (unsigned i = 0; i < 32 && wloopDeferPending(&f.env.worker.dispatch.wake); ++i)
            discard wloopProcessEvents(f.env.loop, 0);
        twfRequire(lineIsAlive(f.application) && (upload ? f.up_size : f.down_size) == start + length &&
                       ! lineInputCost(f.application, upload).charge,
                   "VMess did not settle a large direct stream");
        end();
    }
}

static void finalIncomingNonce(void)
{
    const uint8_t *frames[] = {vector_last_counter, vector_last_counter_auth_aes, vector_last_counter_auth_chacha};
    const size_t   sizes[]  = {
        sizeof(vector_last_counter), sizeof(vector_last_counter_auth_aes), sizeof(vector_last_counter_auth_chacha)};
    for (unsigned mode = 0; mode < ARRAY_SIZE(frames); ++mode)
    {
        cJSON *settings = configuration(mode == 2 ? "chacha20-poly1305" : "aes-128-gcm", false);
        cJSON_AddStringToObject(settings, "encrypted-counter-policy", "strict");
        begin(settings, false);
        sendApplication("A", 1);
        uint8_t header[VMESS_RESPONSE_HEADER_SIZE];
        size_t  length = response(header, sizeof(header), NULL, 0, false);
        sendWire(header, length);
        vmessclient_lstate_t *ls = lineGetState(f.carrier, f.client);
        /* Install the independent vector's session at its final inbound ordinal,
         * avoiding a 65,535-record prelude in this lifecycle fixture. */
        vmessBodyDestroy(&ls->input_crypto);
        twfRequire(vmessBodyInit(&ls->input_crypto,
                                 vector_key,
                                 vector_iv,
                                 mode == 2 ? VMESS_SECURITY_CHACHA20_POLY1305 : VMESS_SECURITY_AES128_GCM,
                                 mode == 0 ? 1 : 29,
                                 1,
                                 false,
                                 kVmessCounterStrict) == kWCryptoOk,
                   "final inbound session setup failed");
        ls->input_crypto.counter = UINT16_MAX;
        sendWire(frames[mode], sizes[mode]);
        twfRequire(! lineIsAlive(f.application) && f.down_size == 4 && memoryCompare(f.down, "last", 4) == 0,
                   "final inbound data was lost or allowed nonce reuse");
        end();
    }
}

/* Inspect each submitted record, including the actual ordinal-zero prelude.
 * Captures are reset after each synchronous exchange; no giant golden corpus. */
static size_t openTx(vmess_body_ctx_t *decoder, size_t cursor, uint8_t *out, size_t capacity)
{
    const size_t prefix = vmessBodyLengthSize(decoder);
    uint32_t     body   = 0;
    twfRequire(cursor <= f.up_size && f.up_size - cursor >= prefix &&
                   vmessBodyLengthOpen(decoder, f.up + cursor, prefix, &body) == kWCryptoOk,
               "submitted record length did not authenticate");
    cursor += prefix;
    size_t written = 0;
    bool   eof     = false;
    twfRequire(f.up_size - cursor == body &&
                   vmessBodyOpen(decoder, f.up + cursor, body, out, capacity, &written, &eof) == kWCryptoOk && ! eof,
               "submitted record body did not authenticate or was split");
    return written;
}

static void runtimeCounterWrap(void)
{
    const char *names[] = {"aes-128-gcm", "chacha20-poly1305"};
    for (unsigned mode = 0; mode < ARRAY_SIZE(names); ++mode)
        for (unsigned udp = 0; udp < 2; ++udp)
        {
            cJSON *settings = configuration(names[mode], udp);
            cJSON_AddBoolToObject(settings, "authenticated-length", true);
            begin(settings, udp);
            vmess_body_ctx_t decoder = {0};
            enum
            {
                kRecords = 2 * 65536 + 2
            };
            for (unsigned ordinal = 0; ordinal < kRecords; ++ordinal)
            {
                sendApplication("W", 1);
                if (ordinal == 0)
                {
                    readRequest();
                    twfRequire(vmessBodyInit(&decoder,
                                             f.request.key,
                                             f.request.iv,
                                             f.request.security,
                                             f.request.options,
                                             f.request.command,
                                             false,
                                             kVmessCounterWrap) == kWCryptoOk,
                               "runtime peer body initialization failed");
                }
                uint8_t decoded[16], wire[256];
                twfRequire(openTx(&decoder, ordinal == 0 ? f.request_size : 0, decoded, sizeof(decoded)) == 1 &&
                               decoded[0] == 'W',
                           "runtime rollover TX lost plaintext");
                f.up_size     = 0;
                size_t length = response(wire, sizeof(wire), "R", 1, false);
                /* Split the length prefix at the boundary to retain pending-mask semantics. */
                if ((ordinal & 65535) >= 65534)
                {
                    sendWire(wire, 1);
                    sendWire(wire + 1, length - 1);
                }
                else
                    sendWire(wire, length);
                twfRequire(lineIsAlive(f.application) && f.down_size == 1 && f.down[0] == 'R',
                           "runtime rollover closed or changed response plaintext");
                f.down_size = 0;
            }
            vmessclient_tstate_t *ts = tunnelGetState(f.client);
            twfRequire(f.init_count == 1 && atomicLoadU64Relaxed(&ts->stats.tx_records) == kRecords &&
                           atomicLoadU64Relaxed(&ts->stats.rx_records) == kRecords &&
                           atomicLoadU64Relaxed(&ts->stats.tx_wraps) == 2 &&
                           atomicLoadU64Relaxed(&ts->stats.rx_wraps) == 2,
                       "runtime test did not prove two wraps on one association");
            vmessBodyDestroy(&decoder);
            end();
        }
}

static void terminationPolicy(void)
{
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned enabled = 0; enabled < 2; ++enabled)
        {
            cJSON *settings = configuration("aes-128-gcm", udp);
            cJSON_AddBoolToObject(settings, "send-termination", enabled != 0);
            begin(settings, udp);
            finishApplication();
            twfRequire(f.up_size == 0, "idle termination emitted a request");
            end();
            settings = configuration("aes-128-gcm", udp);
            cJSON_AddBoolToObject(settings, "send-termination", enabled != 0);
            begin(settings, udp);
            sendApplication("A", 1);
            size_t before = f.up_size;
            finishApplication();
            twfRequire((f.up_size > before) == (enabled != 0) && f.transport_finishes == 1,
                       "termination setting did not control final record");
            twfRequire(f.up_size_at_finish == f.up_size, "transport Finish preceded authenticated termination");
            expectTx("A", 1);
            expectOnlyReason(kVmessClientReasonNormalClose);
            end();
            settings = configuration("aes-128-gcm", udp);
            cJSON_AddBoolToObject(settings, "send-termination", enabled != 0);
            cJSON_AddStringToObject(settings, "encrypted-counter-policy", "strict");
            begin(settings, udp);
            sendApplication("A", 1);
            vmessclient_lstate_t *ls  = lineGetState(f.carrier, f.client);
            ls->output_crypto.counter = UINT16_MAX;
            before                    = f.up_size;
            sendApplication("B", 1);
            twfRequire(! lineIsAlive(f.application) && (f.up_size > before) == (enabled != 0),
                       "strict exhaustion ignored termination policy");
            expectOnlyReason(kVmessClientReasonStrictExhaustion);
            end();
            settings = configuration("aes-128-gcm", udp);
            cJSON_AddBoolToObject(settings, "send-termination", enabled != 0);
            begin(settings, udp);
            sendApplication("A", 1);
            uint8_t wire[256];
            size_t  length = response(wire, sizeof(wire), NULL, 0, true);
            sendWire(wire, length);
            twfRequire(! lineIsAlive(f.application), "termination option refused incoming authenticated EOF");
            end();
        }
}

static void packetAddress(void)
{
    const char   *names[] = {"aes-128-gcm", "chacha20-poly1305", "none"};
    const uint8_t v4[]    = {1, 127, 0, 0, 1, 1, 187};
    const uint8_t v6[]    = {2, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187};
    for (unsigned mode = 0; mode < ARRAY_SIZE(names); ++mode)
        for (unsigned ipv6 = 0; ipv6 < 2; ++ipv6)
        {
            cJSON *settings = configuration(names[mode], true);
            cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
            if (ipv6)
                cJSON_ReplaceItemInObjectCaseSensitive(settings, "address", cJSON_CreateString("2001:db8::1"));
            begin(settings, true);
            sendApplication(NULL, 0);
            readRequest();
            twfRequire(vmessRequestIsPacketAddr(&f.request), "packetaddr did not use exact magic request destination");
            vmess_body_ctx_t decoder = {0};
            twfRequire(vmessBodyInit(&decoder,
                                     f.request.key,
                                     f.request.iv,
                                     f.request.security,
                                     f.request.options,
                                     2,
                                     false,
                                     kVmessCounterWrap) == kWCryptoOk,
                       "packetaddr decoder setup");
            uint8_t        plain[65536];
            const uint8_t *envelope      = ipv6 ? v6 : v4;
            size_t         envelope_size = ipv6 ? sizeof(v6) : sizeof(v4);
            size_t         got           = openTx(&decoder, f.request_size, plain, sizeof(plain));
            twfRequire(got == envelope_size && memoryCompare(plain, envelope, got) == 0,
                       "packetaddr empty datagram envelope differs from independent vector");
            f.up_size = 0;
            uint8_t wire[66048];
            size_t  length = response(wire, sizeof(wire), envelope, envelope_size, false);
            sendWire(wire, length);
            twfRequire(f.down_calls == 1 && f.datagram_sizes[0] == 0 && lineIsAlive(f.application),
                       "packetaddr header-only record did not deliver empty datagram");
            size_t maximum = vmessBodyMaxPlaintext(f.request.security, f.request.options) - envelope_size;
            uint8_t              *data    = memoryAllocate(maximum + 1);
            memorySet(data, 'D', maximum + 1);
            sendApplication(data, maximum + 1);
            twfRequire(f.up_size == 0, "oversized packetaddr input emitted wire bytes");
            sendApplication(data, maximum);
            got = openTx(&decoder, 0, plain, sizeof(plain));
            twfRequire(got == maximum + envelope_size && memoryCompare(plain, envelope, envelope_size) == 0 &&
                           memoryCompare(plain + envelope_size, data, maximum) == 0,
                       "packetaddr maximum was split");
            f.up_size = 0;
            length    = response(wire, sizeof(wire), plain, got, false);
            sendWire(wire, length);
            twfRequire(f.down_calls == 2 && f.datagram_sizes[1] == maximum && memoryCompare(f.down, data, maximum) == 0,
                       "near-limit packetaddr reply changed payload");
            plain[1] ^= 1;
            length = response(wire, sizeof(wire), plain, envelope_size, false);
            sendWire(wire, length);
            vmessclient_tstate_t *ts = tunnelGetState(f.client);
            twfRequire(f.down_calls == 2 && lineIsAlive(f.application) &&
                           atomicLoadU64Relaxed(&ts->stats.reasons[kVmessClientReasonUnexpectedSource]) == 1,
                       "unexpected packetaddr source was delivered or closed association");
            length = response(wire, sizeof(wire), "bad", 3, false);
            sendWire(wire, length);
            twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier),
                       "malformed packetaddr envelope survived");
            memoryFree(data);
            vmessBodyDestroy(&decoder);
            end();
        }
    cJSON *settings = configuration("aes-128-gcm", true);
    cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "address", cJSON_CreateString("unresolved.example.test"));
    begin(settings, true);
    twfRequire(! lineIsAlive(f.application) && f.init_count == 0, "packetaddr unresolved domain opened a transport");
    end();
    settings = configuration("aes-128-gcm", true);
    cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "address", cJSON_CreateString("dest_context->address"));
    initial_address     = "resolved.example.test";
    initial_resolved_ip = "127.0.0.1";
    begin(settings, true);
    initial_address = initial_resolved_ip = NULL;
    twfRequire(lineIsAlive(f.application) && f.init_count == 1, "packetaddr rejected a locally resolved hostname");
    sendApplication(NULL, 0);
    readRequest();
    twfRequire(vmessRequestIsPacketAddr(&f.request), "resolved packetaddr request lost its wire destination");
    end();
    /* Dynamic TCP retains its ordinary destination, even when packetaddr is selected. */
    settings = configuration("aes-128-gcm", false);
    cJSON_ReplaceItemInObjectCaseSensitive(settings, "protocol", cJSON_CreateString("dest_context->protocol"));
    cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
    begin(settings, false);
    sendApplication("A", 1);
    expectTx("A", 1);
    end();
}

static void packetAddressReentry(void)
{
    const uint8_t envelope[] = {1, 127, 0, 0, 1, 1, 187, 'R'};
    for (unsigned boundary = 1; boundary <= 4; ++boundary)
        for (unsigned action = kCloseApplication; action <= kCloseTransport; ++action)
        {
            cJSON *settings = configuration("aes-128-gcm", true);
            cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
            initial_action = boundary == 1 ? action : 0;
            begin(settings, true);
            initial_action = 0;
            if (boundary != 1)
            {
                f.boundary = boundary;
                f.action   = action;
                if (boundary == 2)
                    tunnelPrevDownstreamEst(f.next, f.carrier);
                else
                {
                    sendApplication("A", 1);
                    if (boundary == 4)
                    {
                        uint8_t wire[256];
                        size_t  length = response(wire, sizeof(wire), envelope, sizeof(envelope), false);
                        sendWire(wire, length);
                    }
                }
            }
            twfRequire(! lineIsAlive(f.application) && ! lineIsAlive(f.carrier),
                       "packetaddr reentry retained an owned carrier");
            end();
        }
}

static api_result_t queryStats(const char *request, size_t response_limit, size_t working_limit, uint64_t deadline)
{
    const node_api_operation_t *operation = nodeApiFind(f.client, "stats");
    twfRequire(operation != NULL && operation->read_only && operation->execution == kNodeApiCallingWorker,
               "stats operation has wrong registry metadata");
    node_api_call_context_t context = {.operation                = "stats",
                                       .principal                = "fixture",
                                       .deadline_ms              = deadline,
                                       .max_response_body_size   = response_limit,
                                       .working_memory_allowance = working_limit};
    return operation->handler(f.client, bytes(f.application, request, strlen(request)), &context);
}

typedef struct stats_publication_s
{
    vmessclient_tstate_t *state;
    atomic_bool           stop;
} stats_publication_t;

static void *publishStats(void *argument)
{
    stats_publication_t *publication = argument;
    while (! atomicLoadExplicit(&publication->stop, memory_order_acquire))
        atomicIncU64Relaxed(&publication->state->stats.tx_records);
    return NULL;
}

static void statsApi(void)
{
    cJSON *settings = configuration("auto", true);
    cJSON_AddBoolToObject(settings, "send-termination", false);
    cJSON_AddStringToObject(settings, "packet-encoding", "packetaddr");
    begin(settings, true);
    sendApplication("A", 1);
    vmessclient_tstate_t *ts = tunnelGetState(f.client);
    atomicStoreU64Relaxed(&ts->stats.tx_application_bytes, UINT64_MAX);
    api_result_t result = queryStats(" {} \n", 4096, 128 * 1024, nodeApiNowMs() + 1000);
    twfRequire(result.result_code == kApiResultOk && result.buffer != NULL, "registered stats dispatch refused");
    char   text[4097];
    size_t length = sbufGetLength(result.buffer);
    twfRequire(length < sizeof(text), "stats output bound");
    memoryCopy(text, sbufGetRawPtr(result.buffer), length);
    text[length] = 0;
    cJSON *body  = cJSON_Parse(text);
    twfRequire(
        body != NULL && strstr(text, "18446744073709551615") != NULL &&
            strstr(text, "\"send_termination\":false") != NULL && strstr(text, "\"security_auto\":true") != NULL &&
            strstr(text, "\"active_applications\":\"1\"") != NULL && strstr(text, "\"active_carriers\":\"1\"") != NULL,
        "stats lost uint64 precision or effective settings/counts");
    cJSON_Delete(body);
    lineReuseBuffer(f.application, result.buffer);
    const char *invalid[] = {"[]", "{\"reset\":true}", "{}x", "{\"a\":{}}", "{\"a\":1,\"a\":1}", "{\"a\\u0000x\":1}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        result = queryStats(invalid[i], 4096, 128 * 1024, nodeApiNowMs() + 1000);
        twfRequire(result.result_code == kApiResultError && result.buffer == NULL,
                   "stats accepted nonempty/invalid body");
    }
    result = queryStats("{}", 1, 128 * 1024, nodeApiNowMs() + 1000);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats ignored response allowance");
    result = queryStats("{}", 4096, 4096, nodeApiNowMs() + 1000);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats ignored allocation allowance");
    result = queryStats("{}", 4096, 128 * 1024, nodeApiNowMs());
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL, "stats ignored deadline");
    buffer_pool_fit_t result_fit;
    twfRequire(bufferpoolQueryBestFit(lineGetBufferPool(f.application), length, 0, &result_fit),
               "stats result geometry unavailable");
    size_t exact_working = 4608 + result_fit.allocation_charge;
    result               = queryStats("{}", 4096, exact_working - 1, nodeApiNowMs() + 1000);
    twfRequire(result.result_code == kApiResultError && result.buffer == NULL,
               "stats omitted fixed metadata from working-memory charge");
    result = queryStats("{}", 4096, exact_working, nodeApiNowMs() + 1000);
    twfRequire(result.result_code == kApiResultOk && result.buffer != NULL,
               "stats rejected inclusive fixed-plus-result working budget");
    lineReuseBuffer(f.application, result.buffer);
    stats_publication_t publication = {.state = ts};
    atomic_init(&publication.stop, false);
    pthread_t publisher;
    twfRequire(pthread_create(&publisher, NULL, publishStats, &publication) == 0, "stats publisher creation failed");
    for (unsigned i = 0; i < 32; ++i)
    {
        result = queryStats("{}", 4096, 128 * 1024, nodeApiNowMs() + 1000);
        twfRequire(result.result_code == kApiResultOk && result.buffer != NULL,
                   "stats refused concurrent synchronized publication");
        lineReuseBuffer(f.application, result.buffer);
    }
    atomicStoreExplicit(&publication.stop, true, memory_order_release);
    twfRequire(pthread_join(publisher, NULL) == 0, "stats publisher join failed");
    end();
}

int main(void)
{
    initWLibc();
    logger_t *logger = loggerCreate();
    loggerSetLevel(logger, LOG_LEVEL_ERROR);
    setNetworkLogger(logger);
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "random initialization failed");
    frandInit();
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "crypto initialization failed");
    TEST_RUN_CASE(bootstrap);
    TEST_RUN_CASE(timing);
    TEST_RUN_CASE(queuedCarrierStartup);
    TEST_RUN_CASE(queuedCarrierTimer);
    TEST_RUN_CASE(coalescedUdp);
    TEST_RUN_CASE(udpTailAtCapacity);
    TEST_RUN_CASE(modesAndSplits);
    TEST_RUN_CASE(reentryAndPressure);
    TEST_RUN_CASE(closeAndMalformed);
    TEST_RUN_CASE(tcpResponseAtTransportFinish);
    TEST_RUN_CASE(destinations);
    TEST_RUN_CASE(reservedPacketAddressTarget);
    TEST_RUN_CASE(recordBufferSizing);
    TEST_RUN_CASE(frameBoundaries);
    TEST_RUN_CASE(terminalReentry);
    TEST_RUN_CASE(directTerminalFinishPostcondition);
    TEST_RUN_CASE(retainedBytesAndAllocation);
    TEST_RUN_CASE(busyInputLimits);
    TEST_RUN_CASE(finalIncomingNonce);
    TEST_RUN_CASE(runtimeCounterWrap);
    TEST_RUN_CASE(terminationPolicy);
    TEST_RUN_CASE(packetAddress);
    TEST_RUN_CASE(packetAddressReentry);
    TEST_RUN_CASE(statsApi);
    wCryptoGlobalCleanup();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    networkloggerDestroy();
    return 0;
}
