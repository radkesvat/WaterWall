/*
 * Covers: httpserver reentrant finish; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: Reentrant final writes, deferred carrier close/reset, later DATA and queued DATA after service Finish;
 * graceful GOAWAY on the accepted stream, fixed drain deadlines, timer refusal and quiesced cleanup; service context
 * publication, inline Init Finish, independent sibling cancellation, refused admission and worker Stop settlement;
 * early responses before detection or CONNECT, WebSocket Close under partial credit,
 * constructor callback registration, immutable callback tables and HTTP/2 DATA admission during a credit stall.
 * CTest: waterwall.httpserver_reentrant_finish_unit
 */
/*
 * HttpServer sends the HTTP/1 final chunk while handling downstream Finish. An
 * upstream Finish may re-enter from the previous tunnel during the first
 * payload callback, so the remaining chunks and a reflected Finish must stop.
 * HTTP/2 also closes with a partially consumed provider and pending payloads,
 * both during an ordinary response send and while flushing downstream Finish.
 * A zero peer window also holds final responses across callbacks: carrier Finish
 * must cancel that wait, while request DATA must stop reaching a finished service
 * without preventing WINDOW_UPDATE from releasing the complete response.
 */
#include "HttpServer/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "tunnel_dispatch.h"
#include "wloop_internal.h"

enum
{
    kTestLargeBufferSize = 4096,
    kForcedSendChunkSize = 2,
    kHttp2BodySize       = 32768,
    kHttp2FrameSize      = 16384
};

static uint32_t forced_send_chunk_size = kForcedSendChunkSize;
static uint64_t now_us;
static unsigned timer_add_calls, timer_reset_calls;
static uint32_t timer_reset_ms;
static bool     refuse_timer_add, refuse_timer_reset;

static nghttp2_session_callbacks *published_http2_callbacks;
static unsigned                   http2_callback_setter_calls;

static void recordHttp2CallbackRegistration(nghttp2_session_callbacks *callbacks)
{
    twfRequire(callbacks != published_http2_callbacks, "session creation mutated the published HTTP/2 callback table");
    ++http2_callback_setter_calls;
}

void __real_nghttp2_session_callbacks_set_on_header_callback(nghttp2_session_callbacks *, nghttp2_on_header_callback);
void __wrap_nghttp2_session_callbacks_set_on_header_callback(nghttp2_session_callbacks *callbacks,
                                                             nghttp2_on_header_callback callback);
void __wrap_nghttp2_session_callbacks_set_on_header_callback(nghttp2_session_callbacks *callbacks,
                                                             nghttp2_on_header_callback callback)
{
    recordHttp2CallbackRegistration(callbacks);
    __real_nghttp2_session_callbacks_set_on_header_callback(callbacks, callback);
}

void __real_nghttp2_session_callbacks_set_on_data_chunk_recv_callback(nghttp2_session_callbacks *,
                                                                      nghttp2_on_data_chunk_recv_callback);
void __wrap_nghttp2_session_callbacks_set_on_data_chunk_recv_callback(nghttp2_session_callbacks          *callbacks,
                                                                      nghttp2_on_data_chunk_recv_callback callback);
void __wrap_nghttp2_session_callbacks_set_on_data_chunk_recv_callback(nghttp2_session_callbacks          *callbacks,
                                                                      nghttp2_on_data_chunk_recv_callback callback)
{
    recordHttp2CallbackRegistration(callbacks);
    __real_nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, callback);
}

void __real_nghttp2_session_callbacks_set_on_frame_recv_callback(nghttp2_session_callbacks *,
                                                                 nghttp2_on_frame_recv_callback);
void __wrap_nghttp2_session_callbacks_set_on_frame_recv_callback(nghttp2_session_callbacks     *callbacks,
                                                                 nghttp2_on_frame_recv_callback callback);
void __wrap_nghttp2_session_callbacks_set_on_frame_recv_callback(nghttp2_session_callbacks     *callbacks,
                                                                 nghttp2_on_frame_recv_callback callback)
{
    recordHttp2CallbackRegistration(callbacks);
    __real_nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, callback);
}

void __real_nghttp2_session_callbacks_set_on_stream_close_callback(nghttp2_session_callbacks *,
                                                                   nghttp2_on_stream_close_callback);
void __wrap_nghttp2_session_callbacks_set_on_stream_close_callback(nghttp2_session_callbacks       *callbacks,
                                                                   nghttp2_on_stream_close_callback callback);
void __wrap_nghttp2_session_callbacks_set_on_stream_close_callback(nghttp2_session_callbacks       *callbacks,
                                                                   nghttp2_on_stream_close_callback callback)
{
    recordHttp2CallbackRegistration(callbacks);
    __real_nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, callback);
}

void __real_nghttp2_session_callbacks_set_on_frame_send_callback(nghttp2_session_callbacks *,
                                                                 nghttp2_on_frame_send_callback);
void __wrap_nghttp2_session_callbacks_set_on_frame_send_callback(nghttp2_session_callbacks     *callbacks,
                                                                 nghttp2_on_frame_send_callback callback);
void __wrap_nghttp2_session_callbacks_set_on_frame_send_callback(nghttp2_session_callbacks     *callbacks,
                                                                 nghttp2_on_frame_send_callback callback)
{
    recordHttp2CallbackRegistration(callbacks);
    __real_nghttp2_session_callbacks_set_on_frame_send_callback(callbacks, callback);
}

static void fixtureInitializeHttp2Callbacks(httpserver_tstate_t *ts)
{
    twfRequire(nghttp2_session_callbacks_new(&ts->cbs) == 0, "server callbacks allocation failed");
    twfRequire(httpserverBuildHttp2Headers(ts), "HTTP/2 response header setup failed");
    httpserverTransportInitializeHttp2Callbacks(ts->cbs);
    published_http2_callbacks = ts->cbs;
}

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}

wtimer_t *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb callback, uint32_t timeout_ms, uint32_t repeat);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb callback, uint32_t timeout_ms, uint32_t repeat)
{
    ++timer_add_calls;
    return refuse_timer_add ? NULL : __real_wtimerAdd(loop, callback, timeout_ms, repeat);
}

bool __real_wtimerReset(wtimer_t *, uint32_t);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms);
bool __wrap_wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    ++timer_reset_calls;
    timer_reset_ms = timeout_ms;
    return ! refuse_timer_reset && __real_wtimerReset(timer, timeout_ms);
}

uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool);

uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool)
{
    discard pool;
    return forced_send_chunk_size;
}

typedef struct httpserver_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    master_pool_t   *context_master;
    generic_pool_t  *contexts;
    tunnel_t        *prev;
    tunnel_t        *http;
    tunnel_t        *next;
    line_t          *line;
    line_t          *service;
    line_t          *reentrant_close_wire;
    tunnel_t        *relay, *gate;
    bool             pause_service_init;
    uint32_t         stream_window;
    tunnel_chain_t  *chain;
    nghttp2_session *peer;
    uint32_t         carrier_credit_queued;
    unsigned         carrier_resumes;
    bool             carrier_paused;
    bool             carrier_closes_on_resume;
} httpserver_fixture_t;

static void finishServerFromPrevOnFirstPayload(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twf_trace_t *trace = twfTrace(prev);
    ++trace->prev_payload;
    trace->prev_payload_bytes += sbufGetLength(buf);
    twfRecord(trace, 'p');

    httpserver_lstate_t *ls = lineGetState(line, prev->next);
    if (ls->runtime_proto == kHttpServerRuntimeHttp2)
    {
        const uint8_t *wire = sbufGetRawPtr(buf);
        twfRequire(sbufGetLength(buf) > 9 && wire[3] == NGHTTP2_DATA,
                   "reentrant HTTP/2 close did not occur during DATA output");
        uint32_t frame_length = ((uint32_t) wire[0] << 16) | ((uint32_t) wire[1] << 8) | wire[2];
        twfRequireEqualU32(frame_length, kHttp2FrameSize, "first HTTP/2 read did not leave a partial provider");
        twfRequire(frame_length < kHttp2BodySize && ls->h2_data.active != NULL && ls->h2_data.head != NULL,
                   "HTTP/2 close did not retain both active and pending provider storage");
    }
    lineReuseBuffer(line, buf);

    twfRequireEqualU32(trace->prev_payload, 1, "HttpServer sent payload after the previous direction finished");
    tunnelCloseFrom(prev, line, NULL);
}

static void initializeService(tunnel_t *next, line_t *line)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(next), httpserver_fixture_t, trace);
    twfRequire(line != fixture->line, "HTTP/2 service reused the wire line");
    fixture->service = line;
    ++fixture->trace.next_init;
    lineRef(line);
    if (fixture->pause_service_init)
        tunnelPrevDownstreamPause(next, line);
}

static line_t *fixtureServiceLine(httpserver_fixture_t *fixture)
{
    return fixture->service != NULL ? fixture->service : fixture->line;
}

/* The snapshot fixture starts with a detached service. No next participant
 * belongs to its wire. The close list is the sole outstanding duty. */
static void detachedWireInit(tunnel_t *http, line_t *line)
{
    httpserver_lstate_t *ls = lineGetState(line, http);
    httpserverLinestateInitialize(ls, http, line);
    ls->runtime_proto            = kHttpServerRuntimeHttp1;
    ls->h1_response_headers_sent = true;
    ls->line_role                = kHttpServerLineWire;
}

static line_t *fixtureCreateObservedHttp1Line(httpserver_fixture_t *fixture)
{
    line_t *line = httpTestLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, line);
    return line;
}

static void relayInit(tunnel_t *relay, line_t *wire)
{
    tunnelNextUpstreamInit(relay, wire);
    tunnelMakeTransparent(relay, wire, NULL);
}

static void stopInit(tunnel_t *gate, line_t *wire)
{
    discard gate;
    discard wire;
}

static void fixtureSetupPath(httpserver_fixture_t *fixture, bool delayed)
{
    memoryZero(fixture, sizeof(*fixture));
    forced_send_chunk_size = kForcedSendChunkSize;
    now_us                 = UINT64_C(1000123456);
    timer_add_calls = timer_reset_calls = 0;
    refuse_timer_add = refuse_timer_reset = false;
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);
    fixture->context_master = masterpoolCreateWithCapacity(8);
    fixture->contexts = genericpoolCreateWithDefaultAllocatorAndCapacity(fixture->context_master, sizeof(context_t), 8);
    GSTATE.shortcut_context_pools = &fixture->contexts;

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpserver_tstate_t), sizeof(httpserver_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->http != NULL, "failed to create the HttpServer tunnel");
    httpserver_tstate_t *ts    = tunnelGetState(fixture->http);
    ts->close_drain_timeout_ms = 30000;
    ts->h2_limits              = (h2_limits_t) {.data_limit        = kH2DataDefaultLimit,
                                                .stream_window     = kHttpServerHttp2StreamWindow,
                                                .connection_window = kHttpServerHttp2ConnectionWindow};

    fixture->prev->fnPayloadD = finishServerFromPrevOnFirstPayload;
    fixture->next->fnInitU    = initializeService;
    fixture->http->fnInitU    = httpserverTunnelUpstreamInit;
    fixture->http->fnPayloadU = httpserverTunnelUpstreamPayload;
    fixture->http->fnPayloadD = httpserverTunnelDownstreamPayload;
    fixture->http->fnFinishU  = httpserverTunnelUpstreamFinish;
    fixture->http->fnFinishD  = httpserverTunnelDownstreamFinish;
    fixture->http->fnPauseD   = httpserverTunnelDownstreamPause;
    fixture->http->fnResumeD  = httpserverTunnelDownstreamResume;
    fixture->http->fnPauseU   = httpserverTunnelUpstreamPause;
    fixture->http->fnResumeU  = httpserverTunnelUpstreamResume;
    fixture->http->fnEstD     = httpserverTunnelDownstreamEst;
    fixture->stream_window    = 65535;
    tunnelBind(fixture->http, fixture->next);
    if (delayed)
    {
        fixture->relay = tunnelCreate(NULL, 0, 0);
        fixture->gate  = tunnelCreate(NULL, 0, 0);
        twfRequire(fixture->relay && fixture->gate, "failed to allocate delayed branch");
        fixture->relay->fnInitU = relayInit;
        fixture->gate->fnInitU  = stopInit;
        tunnelBind(fixture->prev, fixture->relay);
        tunnelBind(fixture->relay, fixture->gate);
        tunnelBind(fixture->gate, fixture->http);
        tunnel_t *path[] = {fixture->prev, fixture->relay, fixture->gate, fixture->http, fixture->next};
        fixture->chain   = twfChainCreate(path, ARRAY_SIZE(path), false);
    }
    else
    {
        tunnelBind(fixture->prev, fixture->http);
        fixture->chain = httpTestChain(fixture->http);
    }
    httpserverSplitInitWorkers(ts);
    fixture->line = httpTestLine(fixture->prev);
    if (delayed)
        tunnelNextUpstreamInit(fixture->prev, fixture->line);
}

static void fixtureSetup(httpserver_fixture_t *fixture)
{
    fixtureSetupPath(fixture, false);
}

static void fixtureStartDirect(httpserver_fixture_t *fixture)
{
    ((httpserver_tstate_t *) tunnelGetState(fixture->http))->version_mode = kHttpVersionModeHttp1;
    fixture->next->fnInitU                                                = stopInit;
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    httpserver_lstate_t *ls      = lineGetState(fixture->line, fixture->http);
    ls->h1_headers_parsed        = true;
    ls->h1_response_headers_sent = true;
    tunnelUnblockDownstreamPayload(fixture->http, fixture->line);
}

static void fixtureTeardown(httpserver_fixture_t *fixture)
{
    httpserverSplitWorkerStop(fixture->http, 0, wwLifecycleStartupRollback());
    twfRequireNoLeakedBuffers();
    twfRequire(wloopNTimers(fixture->env.loop) == 0, "HttpServer retained a drain timer after cleanup");
    if (fixture->service)
        twfReleaseObservedLine(fixture->service);
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->chain);
    if (fixture->gate)
    {
        tunnelDestroy(fixture->gate);
        tunnelDestroy(fixture->relay);
    }
    if (fixture->peer != NULL)
    {
        nghttp2_session_del(fixture->peer);
    }
    httpserver_tstate_t *ts   = tunnelGetState(fixture->http);
    published_http2_callbacks = NULL;
    if (ts->cbs != NULL)
    {
        nghttp2_session_callbacks_del(ts->cbs);
    }
    memoryFree(ts->h2_headers.fields);
    httpserverSplitDestroyWorkers(ts);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    GSTATE.shortcut_context_pools = NULL;
    genericpoolDestroy(fixture->contexts);
    masterpoolMakeEmpty(fixture->context_master);
    masterpoolDestroy(fixture->context_master);
    twfWorkerEnvTeardown(&fixture->env);
}

static void fixtureAdvanceTo(httpserver_fixture_t *fixture, uint64_t time_us)
{
    twfRequire(time_us >= now_us, "fixture moved its monotonic clock backwards");
    now_us = time_us;
    twfRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "HttpServer timer dispatch failed");
}

static void fixtureFinishService(httpserver_fixture_t *fixture)
{
    tunnelCloseFrom(fixture->next, fixtureServiceLine(fixture), NULL);
    if (fixture->service != NULL)
    {
        twfRequire(! lineIsAlive(fixture->service), "service Finish returned before exact owned line death");
        twfRequireLineStateZeroed(fixture->service, fixture->http, "service Finish retained its association slot");
        twfRequire(lineIsAlive(fixture->line), "service Finish closed its distinct wire before the close unwound");
        fixtureAdvanceTo(fixture, now_us);
    }
}

static void fixtureStartCapable(httpserver_fixture_t *fixture, http_version_mode_t mode)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->version_mode        = mode;
    ts->status_code         = 200;
    fixtureInitializeHttp2Callbacks(ts);
    /* A real ingress offers TCP before initializing this stream transport. */
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(fixture->line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture->gate ? fixture->gate : fixture->prev, fixture->line);
}

static void initializeServiceWithContext(tunnel_t *next, line_t *line)
{
    initializeService(next, line);
    httpserver_fixture_t *fixture = container_of(twfTrace(next), httpserver_fixture_t, trace);
    line_t               *wire    = fixture->line;
    httpserver_lstate_t  *ls      = lineGetState(line, fixture->http);
    httpserver_lstate_t  *wire_ls = lineGetState(wire, fixture->http);
    httpserver_tstate_t  *ts      = tunnelGetState(fixture->http);
    twfRequire(ls->wire_line == wire && wire_ls->service_line == line && ! list_empty(&ts->split_workers[0].main_lines),
               "service Init ran before association and inventory publication");
    twfRequire(lineGetWID(line) == lineGetWID(wire) && ! line->is_packet_line,
               "service did not preserve the normal line worker geometry");
    twfRequire(line->routing_context.local_listener_port == 8443 && line->routing_context.peer_source_port == 4040 &&
                   lineGetSourceAddressContext(line)->port == 4040 &&
                   lineGetDestinationAddressContext(line)->port == 443,
               "service Init did not receive ingress and destination routing context");
    twfRequire(memcmp(&lineGetSourceAddressContext(line)->ip_address,
                      &lineGetSourceAddressContext(wire)->ip_address,
                      sizeof(ip_addr_t)) == 0 &&
                   memcmp(&lineGetDestinationAddressContext(line)->ip_address,
                          &lineGetDestinationAddressContext(wire)->ip_address,
                          sizeof(ip_addr_t)) == 0,
               "service Init changed source or destination address");
    address_context_t *dest = lineGetDestinationAddressContext(line);
    twfRequire(dest->domain != NULL, "service Init lost the observed destination name");
    twfRequireEqualText(dest->domain, "unit.example", "service Init changed the observed destination name");
    address_context_t *src = lineGetSourceAddressContext(line);
    twfRequire(src->domain != NULL && src->domain != lineGetSourceAddressContext(wire)->domain,
               "service Init lost independent observed source-name storage");
    twfRequireEqualText(src->domain, "peer.example", "service Init changed the observed source name");
    twfRequire(dest->domain != lineGetDestinationAddressContext(wire)->domain &&
                   addresscontextDestinationIsPinned(dest) && addresscontextIsResolverDns(dest) &&
                   (dest->detected_protocols & kAddressContextProtocolTls) != 0 && dest->proto_tcp,
               "service Init lost independent routing metadata storage");
    twfRequireEqualText(lineGetAuthenticatedUsername(line), "test-user", "service Init lost user identity");
    twfRequireEqualText(lineGetAuthenticatedPassword(line), "test-password", "service Init lost credentials");
    twfRequire(lineGetAuthenticatedUsername(line) != lineGetAuthenticatedUsername(wire),
               "service and wire share credential ownership");
    twfRequire(lineGetMark(line) != NULL && memcmp(lineGetMark(line), lineGetMark(wire), sizeof(line_mark_t)) == 0 &&
                   ! lineTunnelIsAttached(line, fixture->relay) && tunnelIsEnabledForLine(fixture->relay, line) &&
                   ! lineTunnelIsAttached(line, fixture->gate) && tunnelIsTransparentForLine(fixture->relay, wire) &&
                   lineTunnelIsAttached(line, fixture->http) && lineTunnelIsAttached(line, next),
               "service Init lost the routing mark or copied the wire participation state");
    twfRequire(line->fallback_mode && line->prefer_ordinary_read_upstream && line->prefer_ordinary_read_downstream &&
                   ! lineHasPeerWriteShutdown(line),
               "service Init lost read policy or inherited the wire's peer write-shutdown marker");
}

static void caseCapableInitPublishesOwnedServiceContext(http_version_mode_t mode)
{
    twfSetCase(mode == kHttpVersionModeHttp2
                   ? "HttpServer version 2 publishes service context before Init"
                   : "HttpServer version both selects stable service geometry before detection");
    httpserver_fixture_t fixture;
    fixtureSetupPath(&fixture, true);
    address_context_t *src  = lineGetSourceAddressContext(fixture.line);
    address_context_t *dest = lineGetDestinationAddressContext(fixture.line);
    twfRequire(addresscontextSetIpAddressPortProtocol(src, "192.0.2.10", 4040, IP_PROTO_TCP) &&
                   addresscontextSetIpAddressPortProtocol(dest, "203.0.113.20", 443, IP_PROTO_TCP),
               "fixture address setup failed");
    twfRequire(addresscontextSetObservedDomain(dest, (const uint8_t *) "unit.example", 12) &&
                   addresscontextSetObservedDomain(src, (const uint8_t *) "peer.example", 12),
               "fixture observed name setup failed");
    addresscontextSetDestinationPinned(dest, true);
    addresscontextSetResolverDns(dest, true);
    dest->detected_protocols |= kAddressContextProtocolTls;
    fixture.line->routing_context.local_listener_port = 8443;
    fixture.line->routing_context.peer_source_port    = 4040;
    lineAddAuthenticatedCredentials(fixture.line, "test-user", "test-password");
    line_mark_t mark = {{0x12, 0x34, 0x56}};
    lineSetMark(fixture.line, &mark);
    twfRequire(tunnelIsTransparentForLine(fixture.relay, fixture.line), "the wire relay never became transparent");
    fixture.line->fallback_mode          = true;
    fixture.line->prefer_ordinary_read_upstream   = true;
    fixture.line->prefer_ordinary_read_downstream = true;
    lineMarkPeerWriteShutdown(fixture.line);
    fixture.next->fnInitU = initializeServiceWithContext;

    fixtureStartCapable(&fixture, mode);

    twfRequireEqualU32(fixture.trace.next_init, 1, "capable Init did not create exactly one service");
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(mode != kHttpVersionModeBoth || ls->runtime_proto == kHttpServerRuntimeUnknown,
               "version both detected the protocol before service geometry was established");
    httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleStartupRollback());
    twfRequireEqualText(fixture.trace.seq, "Ff", "worker Stop did not close the independent service and wire once");
    twfRequireLineStateZeroed(fixture.service, fixture.http, "worker Stop retained the owned service slot");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "worker Stop retained the wire protocol slot");
    fixtureTeardown(&fixture);
}

static void caseCapableInitRefusesStoppedWorker(void)
{
    twfSetCase("HttpServer refuses new service ownership after component WorkerStop");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    wloopCloseNormalAdmission(fixture.env.loop);
    wloopBeginQuiesce(fixture.env.loop);
    httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleStartupRollback());
    fixtureStartCapable(&fixture, kHttpVersionModeHttp2);
    twfRequire(fixture.service == NULL && fixture.trace.next_init == 0, "closed admission published a new service");
    twfRequireEqualText(fixture.trace.seq, "f", "refused service Init did not synchronously close its wire");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "refused service Init retained protocol storage");
    fixtureTeardown(&fixture);
}

static void finishServiceDuringInit(tunnel_t *next, line_t *line)
{
    initializeService(next, line);
    httpserver_fixture_t *fixture = container_of(twfTrace(next), httpserver_fixture_t, trace);
    tunnelCloseFrom(next, line, NULL);
    twfRequire(! lineCanStartWork(line, next) && lineTunnelIsAttached(line, fixture->http),
               "service Init close reentered its owner in the opposite direction");
    twfRequire(lineIsAlive(fixture->line) && fixture->trace.prev_finish == 0,
               "inline service Finish reentered its sibling owner close");
}

static void caseServiceFinishesDuringInit(void)
{
    twfSetCase("HttpServer settles exact service Finish during inline next Init");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.next->fnInitU = finishServiceDuringInit;
    fixtureStartCapable(&fixture, kHttpVersionModeHttp2);
    twfRequire(fixture.service != NULL && ! lineIsAlive(fixture.service) && lineIsAlive(fixture.line),
               "Init return did not preserve the independent wire close obligation");
    fixtureAdvanceTo(&fixture, now_us);
    twfRequireEqualText(fixture.trace.seq, "f", "inline service failure reflected or lost a Finish");
    fixtureTeardown(&fixture);
}

static void caseFinishDuringFirstFinalChunkStopsRemainingOutput(void)
{
    twfSetCase("HttpServer Finish during first final-chunk payload");

    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureStartDirect(&fixture);

    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);

    twfRequireEqualText(fixture.trace.seq, "p", "HttpServer emitted a callback after re-entrant Finish");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "HttpServer did not stop after the first payload");
    twfRequireEqualU32(
        fixture.trace.prev_payload_bytes, kForcedSendChunkSize, "HttpServer did not use the forced first chunk");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HttpServer reflected Finish toward the finished previous side");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "HttpServer reflected Finish toward the original sender");
    twfRequire(! lineIsAlive(fixture.line), "wire owner did not complete its initiated close");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "HttpServer line state was not destroyed exactly once");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "HttpServer leaked a line reference");

    fixtureTeardown(&fixture);
}

static void closeAdmissionOnFirstWirePayload(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    twfPrevPayload(prev, line, buf);
    if (fixture->trace.prev_payload == 1)
    {
        twfRequire(wloopCloseNormalAdmission(fixture->env.loop), "failed to close admission during final output");
        httpserverQueueClose(fixture->http, fixture->reentrant_close_wire, kHttpServerSplitCloseResponse);
    }
}

static void caseDeferredWireClosesHandOffToStop(void)
{
    twfSetCase("HttpServer finishes its wire-close snapshot and leaves reentrant work for Stop");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.http->fnInitU = detachedWireInit;
    tunnelNextUpstreamInit(fixture.prev, fixture.line);
    line_t *older                = fixtureCreateObservedHttp1Line(&fixture);
    line_t *newer                = fixtureCreateObservedHttp1Line(&fixture);
    fixture.reentrant_close_wire = newer;
    fixture.prev->fnPayloadD     = closeAdmissionOnFirstWirePayload;

    httpserver_lstate_t *first_ls = lineGetState(fixture.line, fixture.http);
    httpserver_lstate_t *older_ls = lineGetState(older, fixture.http);
    httpserver_lstate_t *newer_ls = lineGetState(newer, fixture.http);
    first_ls->line_role = older_ls->line_role = newer_ls->line_role = kHttpServerLineWire;
    httpserverQueueClose(fixture.http, fixture.line, kHttpServerSplitCloseResponse);
    httpserverQueueClose(fixture.http, older, kHttpServerSplitCloseResponse);

    fixtureAdvanceTo(&fixture, now_us);
    twfRequireEqualText(fixture.trace.seq, "pppfpppf", "stop request interrupted the admitted wire-close snapshot");
    twfRequire(! lineIsAlive(fixture.line) && ! lineIsAlive(older) && lineIsAlive(newer),
               "normal dispatch did not finish its snapshot and leave newly queued work for Stop");
    httpserver_tstate_t *ts      = tunnelGetState(fixture.http);
    struct list_head    *pending = &ts->split_workers[0].pending_close;
    twfRequire(pending->next == &newer_ls->split_entry && pending->prev == &newer_ls->split_entry,
               "reentrant close did not remain alone after the older snapshot finished");

    wloopQuiesceNormalWork(fixture.env.loop);
    httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleStartupRollback());
    twfRequireEqualText(fixture.trace.seq, "pppfpppfpppf", "Stop missed or duplicated a deferred wire close");
    twfRequire(! lineIsAlive(older) && ! lineIsAlive(newer), "Stop retained a pending wire");
    twfReleaseObservedLine(older);
    twfReleaseObservedLine(newer);
    fixtureTeardown(&fixture);
}

static void discardSetupWire(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    discard prev;
    lineReuseBuffer(line, buf);
}

static nghttp2_ssize deferRequestBody(nghttp2_session *session, int32_t stream_id, uint8_t *buf, size_t length,
                                      uint32_t *data_flags, nghttp2_data_source *source, void *userdata)
{
    discard session;
    discard stream_id;
    discard buf;
    discard length;
    discard data_flags;
    discard source;
    discard userdata;
    return NGHTTP2_ERR_DEFERRED;
}

static void fixtureCreatePeer(httpserver_fixture_t *fixture, uint32_t window)
{
    nghttp2_session_callbacks *callbacks = NULL;
    twfRequire(nghttp2_session_callbacks_new(&callbacks) == 0, "peer callbacks allocation failed");
    twfRequire(nghttp2_session_client_new(&fixture->peer, callbacks, NULL) == 0, "peer session allocation failed");
    nghttp2_session_callbacks_del(callbacks);
    nghttp2_settings_entry settings = {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, window};
    twfRequire(nghttp2_submit_settings(fixture->peer, NGHTTP2_FLAG_NONE, &settings, 1) == 0, "peer SETTINGS failed");
}

static void fixturePrepareHttp2(httpserver_fixture_t *fixture, bool blocked_response)
{
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    fixtureStartCapable(fixture, kHttpVersionModeHttp2);
    twfRequire(fixture->service != NULL && lineIsAlive(fixture->service), "HTTP/2 service missing after Init");

    fixtureCreatePeer(fixture, blocked_response ? 0 : fixture->stream_window);
    nghttp2_nv headers[] = {
        {(uint8_t *) ":method", (uint8_t *) "GET", 7, 3, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":path", (uint8_t *) "/", 5, 1, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":authority", (uint8_t *) "unit.test", 10, 9, NGHTTP2_NV_FLAG_NONE},
    };
    nghttp2_data_provider2 provider = {.read_callback = deferRequestBody};
    twfRequire(nghttp2_submit_request2(
                   fixture->peer, NULL, headers, ARRAY_SIZE(headers), blocked_response ? &provider : NULL, NULL) == 1,
               "peer request submission failed");
    for (unsigned i = 0; i < 8; ++i)
    {
        const uint8_t *wire   = NULL;
        nghttp2_ssize  length = nghttp2_session_mem_send2(fixture->peer, &wire);
        twfRequire(length >= 0, "peer request serialization failed");
        if (length == 0)
        {
            break;
        }
        twfRequire(nghttp2_session_mem_recv2(ls->session, wire, (size_t) length) == length,
                   "server rejected peer request bytes");
    }
    twfRequire(ls->h2_stream_id == 1 && ! ls->h2_request_rejected, "HTTP/2 request was not accepted");

    fixture->prev->fnPayloadD = discardSetupWire;
    twfRequire(httpserverTransportSubmitHttp2ResponseHeaders(fixture->http, fixture->line, ls, false),
               "HTTP/2 response headers failed");
    fixture->prev->fnPayloadD = finishServerFromPrevOnFirstPayload;
    forced_send_chunk_size    = kTestLargeBufferSize;
}

static sbuf_t *fixturePayload(httpserver_fixture_t *fixture, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(fixture->env.pool, length, 0);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), 0x5a, length);
    return buf;
}

static void fixtureFeedWire(httpserver_fixture_t *fixture, const uint8_t *bytes, uint32_t length)
{
    sbuf_t *input = fixturePayload(fixture, length);
    sbufWrite(input, bytes, length);
    tunnelUpstreamPayload(fixture->http, fixture->line, input);
}

static void caseBadRequestClosesWire(bool capable)
{
    twfSetCase("HttpServer wire owner finishes while accepting the framing error response");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    if (capable)
        fixtureStartCapable(&fixture, kHttpVersionModeBoth);
    else
    {
        fixtureStartDirect(&fixture);
        httpserver_lstate_t *ls      = lineGetState(fixture.line, fixture.http);
        ls->h1_headers_parsed        = false;
        ls->h1_response_headers_sent = false;
        tunnelBlockDownstreamPayload(fixture.http, fixture.line);
    }

    static const uint8_t request[] = "POST / HTTP/1.1\r\nContent-Length:\r\n\r\n";
    fixtureFeedWire(&fixture, request, sizeof(request) - 1);
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_payload_bytes > kForcedSendChunkSize,
               "framing error did not hand off the complete response before wire close");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "framing error retained wire state");
    if (capable)
    {
        twfRequireEqualText(fixture.trace.seq, "p", "wire close nested a sibling Finish");
        fixtureAdvanceTo(&fixture, now_us);
        twfRequire(! lineIsAlive(fixture.service), "detached service survived the close turn");
    }
    twfRequireEqualText(fixture.trace.seq, capable ? "pF" : "Fp", "framing error lost or reflected a Finish");
    fixtureTeardown(&fixture);
}

static void caseWebSocketPongClosesWire(void)
{
    twfSetCase("HttpServer releases the decoded Ping when Pong delivery closes the wire");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureStartDirect(&fixture);
    ((httpserver_tstate_t *) tunnelGetState(fixture.http))->websocket_enabled            = true;
    ((httpserver_lstate_t *) lineGetState(fixture.line, fixture.http))->websocket_active = true;
    const uint8_t ping[] = {0x89, 0x81, 1, 2, 3, 4, 'x' ^ 1};
    fixtureFeedWire(&fixture, ping, sizeof(ping));
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_payload_bytes == 3,
               "the wire did not receive a complete Pong before closing");
    twfRequireEqualText(fixture.trace.seq, "pF", "Pong close lost or reflected a Finish");
    fixtureTeardown(&fixture);
}

static void nestedWebSocketControl(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    twfPrevPayload(prev, wire, buf);
    if (fixture->trace.prev_payload == 1)
    {
        const uint8_t ping[] = {0x89, 0x81, 1, 2, 3, 4, 'x' ^ 1};
        fixtureFeedWire(fixture, ping, sizeof(ping));
    }
}

static void caseWebSocketDataWithoutHeadroom(void)
{
    twfSetCase("HttpServer completes an unpadded WebSocket data frame before a nested Pong");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureStartDirect(&fixture);
    ((httpserver_tstate_t *) tunnelGetState(fixture.http))->websocket_enabled = true;
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    ls->h1_headers_parsed   = true;
    ls->websocket_active    = true;
    uint8_t wire[32];
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire);
    fixture.prev->fnPayloadD       = nestedWebSocketControl;
    sbuf_t *body                   = fixturePayload(&fixture, 1);
    twfRequire(sbufGetHeadroom(body) == 0, "WebSocket fixture unexpectedly has prepend space");
    tunnelDownstreamPayload(fixture.http, fixture.line, body);
    const uint8_t expected[] = {0x82, 1, 0x5a, 0x8a, 1, 'x'};
    twfRequire(fixture.trace.capture_len == sizeof(expected) && memcmp(wire, expected, sizeof(expected)) == 0,
               "Pong bytes interrupted a binary frame without headroom");
    tunnelCloseFrom(fixture.prev, fixture.line, NULL);
    fixtureTeardown(&fixture);
}

/* Empty SETTINGS and HEADERS with indexed POST, http and / plus a literal authority. */
static const uint8_t kOpeningRequest[] = HTTP2_MAGIC "\x00\x00\x00\x04\x00\x00\x00\x00\x00"
                                                     "\x00\x00\x0e\x01\x04\x00\x00\x00\x01"
                                                     "\x83\x86\x84\x01\x09"
                                                     "unit.test";

static void fixtureDetectHttp2(httpserver_fixture_t *fixture, uint32_t split)
{
    fixtureSetup(fixture);
    fixture->prev->fnPayloadD = discardSetupWire;
    fixtureStartCapable(fixture, kHttpVersionModeBoth);
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->expected_method     = (char *) "POST";
    ts->expected_path       = (char *) "/";
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);

    if (split != 0)
    {
        fixtureFeedWire(fixture, kOpeningRequest, split);
        twfRequire(lineIsAlive(fixture->line) && ls->runtime_proto == kHttpServerRuntimeUnknown &&
                       bufferstreamGetLength(&ls->in_stream) == split,
                   "server consumed a partial HTTP/2 preface as an HTTP/1 request");
    }
    fixtureFeedWire(fixture, kOpeningRequest + split, sizeof(kOpeningRequest) - 1 - split);
    twfRequire(lineIsAlive(fixture->line) && ls->runtime_proto == kHttpServerRuntimeHttp2 && ls->h2_stream_id == 1 &&
                   ! ls->h2_request_rejected,
               "server did not preserve the complete HTTP/2 opening request");
}

static void caseFragmentedHttp2Preface(void)
{
    twfSetCase("HttpServer both mode waits through each possible HTTP/2 preface split");
    for (uint32_t split = 1; split < HTTP2_MAGIC_LEN; ++split)
    {
        httpserver_fixture_t fixture;
        fixtureDetectHttp2(&fixture, split);
        tunnelCloseFrom(fixture.prev, fixture.line, NULL);
        fixtureTeardown(&fixture);
    }
}

static void nestedHttp2Response(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    twfPrevPayload(prev, wire, buf);
    if (fixture->trace.prev_payload != 1)
        return;

    /* The outer HEADERS frame is only partly handed off. Both a new DATA
     * provider and control output must wait until its remaining bytes pass. */
    const uint8_t ping[] = {0, 0, 8, NGHTTP2_PING, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
    fixtureFeedWire(fixture, ping, sizeof(ping));
    sbuf_t *second = fixturePayload(fixture, 1);
    sbufWrite(second, "B", 1);
    tunnelDownstreamPayload(fixture->http, fixture->service, second);
}

static void caseNestedHttp2Response(void)
{
    twfSetCase("HttpServer completes HTTP/2 HEADERS before nested PING and queued DATA");
    httpserver_fixture_t fixture;
    fixtureDetectHttp2(&fixture, 0);
    uint8_t wire[256];
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire);
    fixture.prev->fnPayloadD       = nestedHttp2Response;
    sbuf_t *first                  = fixturePayload(&fixture, 1);
    sbufWrite(first, "A", 1);
    tunnelDownstreamPayload(fixture.http, fixture.service, first);
    unsigned data_count = 0, ping_count = 0;
    for (uint32_t pos = 0; pos < fixture.trace.capture_len;)
    {
        http2_frame_hd header;
        twfRequire(fixture.trace.capture_len - pos >= HTTP2_FRAME_HDLEN, "nested output split an HTTP/2 header");
        http2FrameHdUnpack(wire + pos, &header);
        if (pos == 0)
            twfRequire(header.type == kHttP2Headers, "nested output preceded response HEADERS");
        pos += HTTP2_FRAME_HDLEN;
        twfRequire(header.length <= fixture.trace.capture_len - pos, "nested output split an HTTP/2 frame");
        if (header.type == kHttP2Data)
        {
            twfRequire(header.length == 1 && wire[pos] == (data_count == 0 ? 'A' : 'B'),
                       "nested DATA overtook the original HTTP/2 response");
            ++data_count;
        }
        if (header.type == kHttP2Ping && (header.flags & NGHTTP2_FLAG_ACK))
            ++ping_count;
        pos += header.length;
    }
    twfRequire(data_count == 2 && ping_count == 1, "nested HTTP/2 output was lost or repeated");
    tunnelCloseFrom(fixture.prev, fixture.line, NULL);
    fixtureTeardown(&fixture);
}

static void caseHttp2FinishDuringActiveProvider(bool finishing_response)
{
    twfSetCase(finishing_response ? "HttpServer HTTP/2 partial provider close during final flush"
                                  : "HttpServer HTTP/2 partial provider close during response payload");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.stream_window = kHttp2FrameSize;
    fixturePrepareHttp2(&fixture, false);

    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(h2DataTryAppend(&ls->h2_data, fixturePayload(&fixture, kHttp2BodySize), false),
               "response provider admission failed");
    twfRequire(h2DataTryAppend(&ls->h2_data, fixturePayload(&fixture, 7), false),
               "pending response provider admission failed");
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    if (finishing_response)
    {
        fixtureFinishService(&fixture);
    }
    else
    {
        tunnelDownstreamPayload(fixture.http, fixtureServiceLine(&fixture), fixturePayload(&fixture, 3));
        fixtureAdvanceTo(&fixture, now_us);
    }

    twfRequireEqualText(fixture.trace.seq,
                        finishing_response ? "p" : "pF",
                        "HTTP/2 output continued or Finish was reflected after reentrant close");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "HTTP/2 output continued after the first DATA fragment");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HTTP/2 reflected Finish toward the previous side");
    twfRequireEqualU32(
        fixture.trace.next_finish, finishing_response ? 0 : 1, "HTTP/2 Finish did not preserve its sender direction");
    twfRequire(! lineIsAlive(fixture.line), "HTTP/2 wire owner did not complete its initiated close");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "HTTP/2 provider state remained after Finish");
    twfRequireEqualU32(
        twfLineRefCount(fixture.line), initial_refc - 1, "HTTP/2 reentrant close leaked a line reference");
    twfRequireNoLeakedBuffers();
    fixtureTeardown(&fixture);
}

static void fixtureQueueBlockedResponse(httpserver_fixture_t *fixture)
{
    fixturePrepareHttp2(fixture, true);
    fixture->prev->fnPayloadD = twfPrevPayload;
    tunnelDownstreamPayload(fixture->http, fixtureServiceLine(fixture), fixturePayload(fixture, kHttp2BodySize));
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    twfRequireEqualU32((uint32_t) h2DataPendingBytes(&ls->h2_data),
                       kHttp2BodySize,
                       "zero peer window did not retain the complete response");
    twfRequireEqualU32(fixture->trace.prev_payload, 0, "response escaped a zero peer window");
}

static void caseWireFinishThenIndependentServiceFinish(void)
{
    twfSetCase("HttpServer independent service Finish cancels its pending sibling notification");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixturePrepareHttp2(&fixture, false);
    tunnelCloseFrom(fixture.prev, fixture.line, NULL);
    twfRequire(lineIsAlive(fixture.service) && fixture.trace.next_finish == 0,
               "wire Finish delivered sibling notification before its close unwound");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "wire Finish retained protocol state");
    tunnelCloseFrom(fixture.next, fixture.service, NULL);
    twfRequire(! lineIsAlive(fixture.service), "independent service Finish waited on queued notification");
    twfRequireLineStateZeroed(fixture.service, fixture.http, "independent service Finish retained its queued entry");
    fixtureAdvanceTo(&fixture, now_us);
    twfRequireEqualText(fixture.trace.seq, "", "canceled sibling notification emitted a duplicate Finish");
    fixtureTeardown(&fixture);
}

static void caseRefusedSiblingTimerSettlesAtStop(void)
{
    twfSetCase("HttpServer refused sibling timer leaves only a distinct wire obligation for Stop");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    wloopCloseNormalAdmission(fixture.env.loop);
    wloopBeginQuiesce(fixture.env.loop);
    tunnelCloseFrom(fixture.next, fixture.service, NULL);
    httpserver_tstate_t *ts = tunnelGetState(fixture.http);
    twfRequire(! lineIsAlive(fixture.service) && lineIsAlive(fixture.line) &&
                   ! wloopDeferPending(&ts->split_workers[0].close_deferred) &&
                   ! list_empty(&ts->split_workers[0].pending_close),
               "refused sibling timer retained the finished service or lost the live wire");
    twfRequireLineStateZeroed(fixture.service, fixture.http, "timer refusal retained the owned service slot");
    httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleStartupRollback());
    twfRequireEqualText(fixture.trace.seq, "f", "worker Stop did not retire the refused wire drain exactly once");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "worker Stop retained the refused response drain");
    fixtureTeardown(&fixture);
}

static void caseHttp2CarrierFinishWhileResponseBlocked(void)
{
    twfSetCase("HttpServer independent carrier Finish while final response waits for WINDOW_UPDATE");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(ls->session != NULL && ls->next_finished && ! ls->h2_end_stream_emitted,
               "service Finish did not defer the window-blocked final response");
    twfRequireEqualText(fixture.trace.seq, "", "service Finish closed before draining its response");

    tunnelCloseFrom(fixture.prev, fixture.line, NULL);

    twfRequireEqualText(fixture.trace.seq, "", "carrier Finish reflected a callback to a finished direction");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "deferred carrier Finish retained HTTP/2 state");
    twfRequire(! lineIsAlive(fixture.line), "carrier owner did not destroy the finished wire");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "deferred carrier Finish leaked a reference");
    fixtureTeardown(&fixture);
}

static void caseHttp2ResetWhileResponseBlocked(void)
{
    twfSetCase("HttpServer RST_STREAM cancels a window-blocked final response");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);

    sbuf_t              *input  = fixturePayload(&fixture, HTTP2_FRAME_HDLEN + 4);
    const http2_frame_hd header = {.length = 4, .type = kHttP2RstStream, .stream_id = 1};
    uint8_t             *wire   = sbufGetMutablePtr(input);
    http2FrameHdPack(&header, wire);
    wire[9]  = 0;
    wire[10] = 0;
    wire[11] = 0;
    wire[12] = NGHTTP2_CANCEL;
    tunnelUpstreamPayload(fixture.http, fixture.line, input);

    twfRequireEqualText(fixture.trace.seq, "f", "RST_STREAM did not close only the remaining carrier direction");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "RST_STREAM retained the impossible response drain");
    twfRequire(! lineIsAlive(fixture.line), "RST_STREAM did not reach the carrier owner");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "RST_STREAM leaked a line reference");
    fixtureTeardown(&fixture);
}

static void finishServiceFromNextPayload(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    twf_trace_t *trace = twfTrace(next);
    ++trace->next_payload;
    trace->next_payload_bytes += sbufGetLength(buf);
    twfRecord(trace, 'P');
    lineReuseBuffer(line, buf);
    twfRequireEqualU32(trace->next_payload, 1, "queued request DATA reached the finished service");
    tunnelCloseFrom(next, line, NULL);
    twfRequire(! lineCanStartWork(line, next), "retired service started new work");
}

static void fixtureFeedData(httpserver_fixture_t *fixture, uint32_t frame_count)
{
    enum
    {
        kDataBytes = 7
    };
    sbuf_t *input = fixturePayload(fixture, frame_count * (HTTP2_FRAME_HDLEN + kDataBytes));
    for (uint32_t i = 0; i < frame_count; ++i)
    {
        const http2_frame_hd header = {.length = kDataBytes, .type = kHttP2Data, .stream_id = 1};
        http2FrameHdPack(&header, sbufGetMutablePtr(input) + i * (HTTP2_FRAME_HDLEN + kDataBytes));
    }
    tunnelUpstreamPayload(fixture->http, fixture->line, input);
}

static void fixtureIncreaseResponseWindow(httpserver_fixture_t *fixture, uint32_t bytes)
{
    sbuf_t              *input  = fixturePayload(fixture, HTTP2_FRAME_HDLEN + 4);
    const http2_frame_hd header = {.length = 4, .type = kHttP2WindowUpdate, .stream_id = 1};
    uint8_t             *wire   = sbufGetMutablePtr(input);
    http2FrameHdPack(&header, wire);
    wire[9]  = (uint8_t) (bytes >> 24);
    wire[10] = (uint8_t) (bytes >> 16);
    wire[11] = (uint8_t) (bytes >> 8);
    wire[12] = (uint8_t) bytes;
    tunnelUpstreamPayload(fixture->http, fixture->line, input);
}

static void pauseDuringResponseCredit(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    lineReuseBuffer(wire, buf);
    prev->fnPayloadD = discardSetupWire;
    /* Delay the first write's Pause across a worker yield. */
    for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        tunnelNextUpstreamPayload(prev, wire, bufferpoolGetSmallBuffer(lineGetBufferPool(wire)));
    tunnelNextUpstreamPause(prev, wire);
}

static void caseHttp2ResponsePressure(void)
{
    twfSetCase("HttpServer retains its provider hold across queued DATA and wire pressure");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixturePrepareHttp2(&fixture, true);
    fixture.next->fnPauseU   = twfNextPause;
    fixture.next->fnResumeU  = twfNextResume;
    fixture.prev->fnPayloadD = pauseDuringResponseCredit;
    const uint32_t bytes     = kHttpServerHttp2PauseDataBytes + 1U;
    tunnelPrevDownstreamPayload(fixture.next, fixture.service, fixturePayload(&fixture, bytes));
    twfRequireEqualText(fixture.trace.seq, "U", "response high water did not hold the service");
    /* Credit for the connection and then the stream. */
    const uint8_t credit[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 0, 0, 16, 0, 0};
    fixtureFeedWire(&fixture, credit, sizeof(credit));
    fixtureIncreaseResponseWindow(&fixture, bytes);
    twfRequire(lineRunnableEventCount(fixture.line) != 0, "DATA feedback did not cross a worker yield");
    twfRequireEqualText(fixture.trace.seq, "U", "service resumed before DATA feedback");
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(fixture.trace.seq, "U", "service resumed through transport pressure");
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(h2DataPendingBytes(&ls->h2_data) >= bytes - 16384 && ls->h2_output.waiting,
               "server kept writing after the first DATA feedback");
    tunnelNextUpstreamResume(fixture.prev, fixture.line);
    twfRequire(h2DataPendingBytes(&ls->h2_data) == 0, "transport Resume stalled the server response");
    twfRequireEqualText(fixture.trace.seq, "UR", "clearing both holds did not Resume once");
    fixtureTeardown(&fixture);
}

static void fixtureRequireResponse(httpserver_fixture_t *fixture, const uint8_t *expected, uint32_t size)
{
    uint32_t body_bytes  = 0;
    uint32_t end_streams = 0;
    uint32_t offset      = 0;
    while (offset < fixture->trace.capture_len)
    {
        twfRequire(fixture->trace.capture_len - offset >= HTTP2_FRAME_HDLEN, "truncated response frame header");
        http2_frame_hd header;
        http2FrameHdUnpack(fixture->trace.capture + offset, &header);
        offset += HTTP2_FRAME_HDLEN;
        twfRequire(header.length <= fixture->trace.capture_len - offset, "truncated response frame body");
        if (header.type == kHttP2Data)
        {
            twfRequire(header.stream_id == 1 && end_streams == 0 && header.length <= size - body_bytes,
                       "unexpected HTTP/2 response DATA");
            for (uint32_t i = 0; i < header.length; ++i)
            {
                twfRequire(fixture->trace.capture[offset + i] == (expected ? expected[body_bytes + i] : 0x5a),
                           "response bytes changed while draining");
            }
            body_bytes += header.length;
            if (header.flags & kHttP2FlagEndStream)
            {
                ++end_streams;
                twfRequireEqualU32(body_bytes, size, "END_STREAM preceded the complete response");
            }
        }
        offset += header.length;
    }
    twfRequireEqualU32(body_bytes, size, "incomplete HTTP/2 response");
    twfRequireEqualU32(end_streams, 1, "response did not emit exactly one END_STREAM");
}

static void caseHttp2DiscardsRequestAfterServiceFinish(bool queued_before_finish, bool fallback_peer_half_closed)
{
    twfSetCase(queued_before_finish ? "HttpServer queued DATA after reentrant service Finish"
                                    : "HttpServer later DATA after service Finish");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    if (fallback_peer_half_closed)
        lineMarkPeerWriteShutdown(fixture.line);
    uint8_t captured[kHttp2BodySize + 4096];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    const uint32_t initial_refc    = twfLineRefCount(fixture.line);
    if (queued_before_finish)
    {
        fixture.next->fnPayloadU = finishServiceFromNextPayload;
        fixtureFeedData(&fixture, 2);
        fixtureAdvanceTo(&fixture, now_us);
    }
    else
    {
        fixtureFinishService(&fixture);
        fixtureFeedData(&fixture, 1);
    }
    twfRequireEqualU32(
        fixture.trace.next_payload, queued_before_finish ? 1 : 0, "request DATA reached the service after Finish");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "discarded request DATA interrupted response drain");
    fixtureIncreaseResponseWindow(&fixture, 65535);

    fixtureRequireResponse(&fixture, NULL, kHttp2BodySize);
    twfRequire(lineHasPeerWriteShutdown(fixture.line) == fallback_peer_half_closed,
               "HttpServer changed the carrier's peer write-shutdown marker");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "completed response did not close the carrier exactly once");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "completed response reflected Finish toward the service");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "completed deferred response retained HTTP/2 state");
    twfRequire(! lineIsAlive(fixture.line), "carrier owner did not destroy the finished wire");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "deferred response leaked a reference");
    fixtureTeardown(&fixture);
}

static void fixtureRequireDrainClosed(httpserver_fixture_t *fixture, uint32_t initial_refc)
{
    twfRequireEqualU32(fixture->trace.prev_finish, 1, "drain failure did not close the carrier exactly once");
    twfRequireEqualU32(fixture->trace.next_finish, 0, "drain failure reflected Finish toward the finished service");
    twfRequireLineStateZeroed(fixture->line, fixture->http, "drain failure retained HTTP/2 state");
    twfRequire(! lineIsAlive(fixture->line), "drain failure did not reach the carrier owner");
    twfRequireEqualU32(twfLineRefCount(fixture->line), initial_refc - 1, "drain failure leaked a line reference");
    twfRequire(wloopNTimers(fixture->env.loop) == 0, "drain failure retained its timer");
    fixtureAdvanceTo(fixture, now_us + UINT64_C(1000000));
    twfRequireEqualU32(fixture->trace.prev_finish, 1, "drain failure notified the carrier again after cleanup");
}

static void fixtureSendPeerOutput(httpserver_fixture_t *fixture)
{
    for (;;)
    {
        const uint8_t      *wire = NULL;
        const nghttp2_ssize n    = nghttp2_session_mem_send2(fixture->peer, &wire);
        twfRequire(n >= 0, "peer serialization failed");
        if (n == 0)
            return;
        twfRequire(lineIsAlive(fixture->line), "wire closed before peer output");
        fixtureFeedWire(fixture, wire, (uint32_t) n);
    }
}

static void fixtureStartWebSocketHttp2(httpserver_fixture_t *fixture, uint32_t window)
{
    fixtureSetup(fixture);
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->websocket_enabled   = true;
    ts->expected_path       = (char *) "/";
    fixtureStartCapable(fixture, kHttpVersionModeHttp2);
    forced_send_chunk_size = kTestLargeBufferSize;
    fixtureCreatePeer(fixture, window);
    uint8_t startup[256];
    fixture->prev->fnPayloadD       = twfPrevPayload;
    fixture->trace.capture          = startup;
    fixture->trace.capture_capacity = sizeof(startup);
    fixtureSendPeerOutput(fixture);
    twfRequire(nghttp2_session_mem_recv2(fixture->peer, startup, fixture->trace.capture_len) ==
                       (nghttp2_ssize) fixture->trace.capture_len &&
                   nghttp2_session_get_remote_settings(fixture->peer, NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL) == 1,
               "peer did not receive extended CONNECT support");
    fixture->trace.capture     = NULL;
    fixture->trace.capture_len = 0;
}

static void fixtureSendConnect(httpserver_fixture_t *fixture)
{
    const nghttp2_nv headers[] = {
        {(uint8_t *) ":method", (uint8_t *) "CONNECT", 7, 7, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":path", (uint8_t *) "/", 5, 1, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":authority", (uint8_t *) "unit.test", 10, 9, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":protocol", (uint8_t *) "websocket", 9, 9, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) "sec-websocket-version", (uint8_t *) "13", 21, 2, NGHTTP2_NV_FLAG_NONE},
    };
    twfRequire(nghttp2_submit_headers(
                   fixture->peer, NGHTTP2_FLAG_END_HEADERS, -1, NULL, headers, ARRAY_SIZE(headers), NULL) == 1,
               "peer CONNECT failed");
    fixtureSendPeerOutput(fixture);
}

static void caseWebSocketPeerClose(uint32_t window, bool expire)
{
    twfSetCase("HttpServer echoes WebSocket Close under HTTP/2 credit before finishing the wire");
    httpserver_fixture_t fixture;
    fixtureStartWebSocketHttp2(&fixture, window);
    fixtureSendConnect(&fixture);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(ls->websocket_active && ls->h2_response_headers_sent, "CONNECT did not open a WebSocket");
    uint8_t captured[128];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    /* Masked Close, code 1000. The final DATA must fit exactly the granted credit. */
    const uint8_t close[] = {
        0, 0, 8, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, 0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2};
    const uint8_t reply[] = {0x88, 2, 0x03, 0xe8};
    fixtureFeedWire(&fixture, close, sizeof(close));
    if (window < sizeof(reply))
    {
        twfRequire(lineIsAlive(fixture.line) && ls->close_drain_timer != NULL && ls->service_line == NULL &&
                       h2DataPendingBytes(&ls->h2_data) == sizeof(reply) - window,
                   "peer Close discarded a blocked reply or kept the service attached");
        const uint64_t deadline = ls->close_drain_deadline_ms;
        fixtureAdvanceTo(&fixture, now_us);
        twfRequire(! lineIsAlive(fixture.service) && fixture.trace.next_finish == 1,
                   "waiting for response credit kept the service open");
        if (expire)
            fixtureAdvanceTo(&fixture, deadline * 1000 + 1000);
        else
            fixtureIncreaseResponseWindow(&fixture, sizeof(reply) - window);
    }
    if (! expire)
        fixtureRequireResponse(&fixture, reply, sizeof(reply));
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1, "Close did not settle the wire once");
    fixtureAdvanceTo(&fixture, now_us);
    twfRequire(! lineIsAlive(fixture.service) && fixture.trace.next_finish == 1,
               "Close did not settle the service once");
    fixtureTeardown(&fixture);
}

static void peerCloseDuringData(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    twfPrevPayload(prev, wire, buf);
    if (fixture->trace.capture_len != 2)
        return;
    /* A peer Close arrives during the first piece of an outbound DATA frame. */
    const uint8_t close[] = {0, 0, 6, NGHTTP2_DATA, 0, 0, 0, 0, 1, 0x88, 0x80, 1, 2, 3, 4};
    fixtureFeedWire(fixture, close, sizeof(close));
    twfRequire(lineIsAlive(wire) && fixture->trace.prev_finish == 0, "nested Close interrupted a DATA frame");
}

static void caseWebSocketPeerCloseDuringData(void)
{
    twfSetCase("HttpServer completes an active HTTP/2 span before a nested WebSocket Close");
    httpserver_fixture_t fixture;
    fixtureStartWebSocketHttp2(&fixture, 65535);
    fixtureSendConnect(&fixture);
    uint8_t captured[128];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    fixture.prev->fnPayloadD       = peerCloseDuringData;
    forced_send_chunk_size         = kForcedSendChunkSize;
    tunnelDownstreamPayload(fixture.http, fixture.service, fixturePayload(&fixture, 1));
    fixtureAdvanceTo(&fixture, now_us);
    const uint8_t expected[] = {0x82, 1, 'Z', 0x88, 0};
    fixtureRequireResponse(&fixture, expected, sizeof(expected));
    twfRequire(fixture.trace.prev_finish == 1 && fixture.trace.next_finish == 1, "nested Close did not settle once");
    fixtureTeardown(&fixture);
}

static void caseServiceFinishesBeforeConnect(bool queued, bool expire)
{
    twfSetCase("HttpServer retains accepted data through delayed extended CONNECT and HTTP/2 credit");
    httpserver_fixture_t fixture;
    fixtureStartWebSocketHttp2(&fixture, 0);
    uint8_t captured[256];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    tunnelDownstreamPayload(fixture.http, fixture.service, fixturePayload(&fixture, 5));
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    tunnelCloseFrom(fixture.next, fixture.service, NULL);
    twfRequire(! lineIsAlive(fixture.service) && lineIsAlive(fixture.line),
               "early service Finish lost line separation");
    if (queued)
        fixtureSendConnect(&fixture);
    fixtureAdvanceTo(&fixture, now_us);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(lineIsAlive(fixture.line) && ls->close_drain_timer != NULL, "early Finish lost the queued response");
    uint64_t deadline = ls->close_drain_deadline_ms;
    if (expire)
        fixtureAdvanceTo(&fixture, deadline * 1000 + 1000);
    else
    {
        if (! queued)
        {
            fixtureAdvanceTo(&fixture, now_us + 100000);
            fixtureSendConnect(&fixture);
        }
        twfRequire(ls->websocket_active && ls->close_drain_deadline_ms == deadline && timer_add_calls == 1,
                   "CONNECT failed or restarted the drain deadline");
        const uint8_t expected[] = {0x82, 5, 'Z', 'Z', 'Z', 'Z', 'Z', 0x88, 0};
        fixtureIncreaseResponseWindow(&fixture, sizeof(expected));
        fixtureRequireResponse(&fixture, expected, sizeof(expected));
    }
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void caseServiceFinishesBeforeDetection(bool http1, bool expire)
{
    twfSetCase("HttpServer keeps a greeting before protocol detection in both mode");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureStartCapable(&fixture, kHttpVersionModeBoth);
    forced_send_chunk_size         = kTestLargeBufferSize;
    uint8_t captured[256]          = {0};
    fixture.prev->fnPayloadD       = twfPrevPayload;
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    tunnelDownstreamPayload(fixture.http, fixture.service, fixturePayload(&fixture, 5));
    fixtureFinishService(&fixture);
    twfRequire(lineIsAlive(fixture.line), "wire discarded output before detection");
    if (http1)
    {
        static const uint8_t request[] = "POST / HTTP/1.1\r\nHost: unit.test\r\n\r\n";
        fixtureFeedWire(&fixture, request, sizeof(request) - 3);
        twfRequire(lineIsAlive(fixture.line) && fixture.trace.capture_len == 0, "partial request released output");
        if (expire)
        {
            /* The input event wins dispatch ahead of the timer in this turn. */
            httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
            now_us                  = ls->close_drain_deadline_ms * 1000;
        }
        fixtureFeedWire(&fixture, request + sizeof(request) - 3, 2);
        fixtureAdvanceTo(&fixture, now_us);
        if (expire)
            twfRequire(fixture.trace.capture_len == 0, "late HTTP/1 request released expired bytes");
        else
            twfRequire(strstr((const char *) captured, "\r\n\r\n5\r\nZZZZZ\r\n0\r\n\r\n") != NULL,
                       "HTTP/1 lost the greeting or the terminal chunk");
    }
    else
    {
        fixtureFeedWire(&fixture, kOpeningRequest, sizeof(kOpeningRequest) - 1);
        fixtureRequireResponse(&fixture, NULL, 5);
    }
    twfRequire(fixture.trace.prev_finish == 1 && fixture.trace.next_finish == 0, "early response Finish mismatch");
    fixtureTeardown(&fixture);
}

static void caseFullGreetingBeforeDetection(void)
{
    twfSetCase("a full HTTP/1 greeting and its framing outlive the finished service");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureStartCapable(&fixture, kHttpVersionModeBoth);
    forced_send_chunk_size         = kTestLargeBufferSize;
    fixture.prev->fnPayloadD       = twfPrevPayload;
    fixture.trace.capture_capacity = kHttpServerPendingBytes + kTestLargeBufferSize;
    fixture.trace.capture          = memoryAllocateZero(fixture.trace.capture_capacity);
    for (unsigned i = 0; i < 2; ++i)
    {
        sbuf_t *buf = bufferpoolGetBestFit(fixture.env.pool, kTunnelPayloadHandoffBytes + 2, 32);
        sbufSetLength(buf, kTunnelPayloadHandoffBytes);
        memorySet(sbufGetMutablePtr(buf), 'A' + i, kTunnelPayloadHandoffBytes);
        tunnelDownstreamPayload(fixture.http, fixture.service, buf);
    }
    fixtureFinishService(&fixture);
    static const uint8_t request[] = "GET / HTTP/1.1\r\nHost: unit.test\r\n\r\n";
    fixtureFeedWire(&fixture, request, sizeof(request) - 1);
    fixtureAdvanceTo(&fixture, now_us);
    const char *part = strstr((const char *) fixture.trace.capture, "\r\n\r\n");
    twfRequire(part != NULL, "missing response headers");
    part += 4;
    for (unsigned i = 0; i < 2; ++i)
    {
        twfRequire(memcmp(part, "100000\r\n", 8) == 0, "missing greeting chunk");
        part += 8;
        for (size_t j = 0; j < kTunnelPayloadHandoffBytes; ++j)
            twfRequire(part[j] == (char) ('A' + i), "greeting changed or reordered");
        part += kTunnelPayloadHandoffBytes;
        twfRequire(memcmp(part, "\r\n", 2) == 0, "truncated greeting chunk");
        part += 2;
    }
    twfRequire(strcmp(part, "0\r\n\r\n") == 0 && fixture.trace.prev_finish == 1 && ! fixture.trace.next_finish,
               "detached response lost its final chunk or Finish");
    memoryFree(fixture.trace.capture);
    fixtureTeardown(&fixture);
}

static void caseHttp2GracefulGoAwayPreservesAcceptedResponse(void)
{
    twfSetCase("HttpServer graceful GOAWAY preserves the accepted stream's independent response drain");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    uint8_t captured[kHttp2BodySize + 4096];
    fixture.trace.capture          = captured;
    fixture.trace.capture_capacity = sizeof(captured);
    const uint32_t initial_refc    = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);
    httpserver_lstate_t *ls       = lineGetState(fixture.line, fixture.http);
    const uint64_t       deadline = ls->close_drain_deadline_ms;
    wtimer_t *const      timer    = ls->close_drain_timer;

    sbuf_t              *input  = fixturePayload(&fixture, HTTP2_FRAME_HDLEN + 8);
    const http2_frame_hd header = {.length = 8, .type = kHttP2Goaway, .stream_id = 0};
    uint8_t             *wire   = sbufGetMutablePtr(input);
    http2FrameHdPack(&header, wire);
    /* The peer has accepted no server-initiated streams; its request stream 1
     * remains eligible to complete after GOAWAY(NO_ERROR). */
    memoryZero(wire + HTTP2_FRAME_HDLEN, 8);
    tunnelUpstreamPayload(fixture.http, fixture.line, input);

    twfRequire(lineIsAlive(fixture.line) && ! lineIsAlive(fixture.service) &&
                   h2DataPendingBytes(&ls->h2_data) == kHttp2BodySize && fixture.trace.prev_finish == 0,
               "graceful GOAWAY discarded the accepted response or revived the service");
    twfRequire(ls->close_drain_deadline_ms == deadline && ls->close_drain_timer == timer,
               "graceful GOAWAY changed the fixed response deadline");
    twfRequire(fixture.trace.next_payload == 0 && fixture.trace.next_finish == 0,
               "graceful GOAWAY called the retired service");

    fixtureIncreaseResponseWindow(&fixture, 65535);
    fixtureRequireResponse(&fixture, NULL, kHttp2BodySize);
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void pauseCarrier(tunnel_t *prev, line_t *line)
{
    discard               line;
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    fixture->carrier_paused       = true;
}

static void offerCarrierCredit(httpserver_fixture_t *fixture, uint32_t bytes)
{
    if (fixture->carrier_paused)
        fixture->carrier_credit_queued += bytes;
    else
        fixtureIncreaseResponseWindow(fixture, bytes);
}

static void resumeCarrier(tunnel_t *prev, line_t *line)
{
    httpserver_fixture_t *fixture = container_of(twfTrace(prev), httpserver_fixture_t, trace);
    twfRequire(fixture->carrier_paused, "carrier received a redundant Resume");
    fixture->carrier_paused = false;
    ++fixture->carrier_resumes;
    if (fixture->carrier_closes_on_resume)
    {
        tunnelCloseFrom(prev, line, NULL);
        return;
    }
    uint32_t credit                = fixture->carrier_credit_queued;
    fixture->carrier_credit_queued = 0;
    if (credit != 0)
    {
        fixtureFeedData(fixture, 1);
        offerCarrierCredit(fixture, credit);
    }
}

enum carrier_resume_case
{
    kCarrierReleasesCredit,
    kCarrierClosesOnResume,
    kCarrierAlreadyResumed,
    kCarrierWithholdsCredit,
};

static void caseHttp2FinishReleasesCarrier(enum carrier_resume_case mode)
{
    twfSetCase("HttpServer service Finish retires carrier Pause while waiting for credit");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.prev->fnPauseD  = pauseCarrier;
    fixture.prev->fnResumeD = resumeCarrier;
    /* Hold reads even before protocol detection, as during h2c startup. */
    fixture.pause_service_init = true;
    fixtureQueueBlockedResponse(&fixture);
    uint8_t captured[kHttp2BodySize + 4096];
    fixture.trace.capture            = captured;
    fixture.trace.capture_capacity   = sizeof(captured);
    fixture.carrier_closes_on_resume = mode == kCarrierClosesOnResume;
    const uint32_t initial_refc      = twfLineRefCount(fixture.line);

    if (mode == kCarrierAlreadyResumed)
        tunnelDownstreamResume(fixture.http, fixtureServiceLine(&fixture));
    if (mode == kCarrierReleasesCredit || mode == kCarrierClosesOnResume)
        offerCarrierCredit(&fixture, 65535);
    fixtureFinishService(&fixture);
    twfRequire(fixture.carrier_resumes == 1 && ! fixture.carrier_paused, "service Finish left carrier reads paused");

    if (mode == kCarrierWithholdsCredit)
    {
        httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
        twfRequire(ls->close_drain_timer != NULL && fixture.trace.prev_finish == 0,
                   "carrier Resume ended a response without credit");
        fixtureAdvanceTo(&fixture, ls->close_drain_deadline_ms * 1000 + 1000);
        fixtureRequireDrainClosed(&fixture, initial_refc);
    }
    else if (mode == kCarrierClosesOnResume)
    {
        twfRequireEqualText(fixture.trace.seq, "", "carrier loss during Resume reflected a callback");
    }
    else
    {
        if (mode == kCarrierAlreadyResumed)
            offerCarrierCredit(&fixture, 65535);
        fixtureRequireResponse(&fixture, NULL, kHttp2BodySize);
        twfRequireEqualU32(fixture.trace.prev_finish, 1, "complete response did not finish the carrier");
    }
    twfRequire(fixture.trace.next_payload == 0 && fixture.trace.next_finish == 0,
               "carrier Resume called the finished service");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "carrier Resume retained HTTP/2 state");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "carrier Resume leaked a reference");
    fixtureTeardown(&fixture);
}

static void caseHttp2DrainDeadlineWithoutInput(void)
{
    twfSetCase("HttpServer fixed drain deadline closes without further client input");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    httpserver_tstate_t *ts     = tunnelGetState(fixture.http);
    ts->close_drain_timeout_ms  = 40;
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    /* A blocked live response has no drain deadline until the service actually finishes. */
    fixtureAdvanceTo(&fixture, now_us + UINT64_C(100000000));
    twfRequire(wloopNTimers(fixture.env.loop) == 0 && fixture.trace.prev_finish == 0,
               "HTTP/2 started its close deadline before service Finish");

    const uint64_t expected_deadline = wloopNowMonotonicMS(fixture.env.loop) + 40;
    fixtureFinishService(&fixture);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(ls->close_drain_deadline_ms == expected_deadline && ls->close_drain_timer != NULL &&
                   wloopNTimers(fixture.env.loop) == 1,
               "service Finish did not arm the configured absolute drain deadline");
    fixtureAdvanceTo(&fixture, (expected_deadline - 1) * 1000);
    twfRequire(fixture.trace.prev_finish == 0 && ls->session != NULL,
               "HTTP/2 drain closed before the configured deadline");
    fixtureAdvanceTo(&fixture, expected_deadline * 1000 + 1000);
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void caseHttp2DrainProgressDoesNotExtendDeadline(void)
{
    twfSetCase("HttpServer request traffic and WINDOW_UPDATE progress do not extend the drain deadline");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    httpserver_tstate_t *ts     = tunnelGetState(fixture.http);
    ts->close_drain_timeout_ms  = 1000;
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);
    httpserver_lstate_t *ls       = lineGetState(fixture.line, fixture.http);
    const uint64_t       deadline = ls->close_drain_deadline_ms;
    wtimer_t *const      timer    = ls->close_drain_timer;

    for (unsigned i = 0; i < 3; ++i)
    {
        fixtureAdvanceTo(&fixture, now_us + 250000);
        fixtureFeedData(&fixture, 1);
        fixtureIncreaseResponseWindow(&fixture, 7);
        twfRequireEqualU32((uint32_t) h2DataPendingBytes(&ls->h2_data),
                           kHttp2BodySize - 7 * (i + 1),
                           "partial WINDOW_UPDATE did not advance the retained response");
        twfRequire(ls->close_drain_deadline_ms == deadline && ls->close_drain_timer == timer && timer_add_calls == 1 &&
                       timer_reset_calls == 0,
                   "traffic or response progress extended the first drain deadline");
        twfRequire(fixture.trace.next_payload == 0 && fixture.trace.prev_finish == 0,
                   "traffic escaped to the finished backend or prematurely closed the drain");
    }
    fixtureAdvanceTo(&fixture, deadline * 1000 + 1000);
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void expireDrainDuringResponseOutput(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twfPrevPayload(prev, line, buf);
    httpserver_lstate_t *ls = lineGetState(line, prev->next);
    twfRequire(ls->close_drain_deadline_ms != 0, "final output began before publishing the drain deadline");
    /* The loop cache stays unchanged while this synchronous downstream callback runs. */
    now_us = ls->close_drain_deadline_ms * 1000;
}

static void caseHttp2DrainExpiresDuringFinalOutput(void)
{
    twfSetCase("HttpServer synchronous final output still obeys the original drain deadline");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixturePrepareHttp2(&fixture, false);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(h2DataTryAppend(&ls->h2_data, fixturePayload(&fixture, kHttp2BodySize), false),
               "final response provider admission failed");
    fixture.prev->fnPayloadD    = expireDrainDuringResponseOutput;
    const uint32_t initial_refc = twfLineRefCount(fixture.line);

    fixtureFinishService(&fixture);

    twfRequireEqualU32(fixture.trace.prev_payload_bytes,
                       kHttp2FrameSize + HTTP2_FRAME_HDLEN,
                       "synchronous final output started another HTTP/2 frame after its deadline");
    twfRequireEqualU32(timer_add_calls, 0, "already expired final output allocated a timer");
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void caseHttp2DrainEarlyTimer(bool refuse_reset)
{
    twfSetCase(refuse_reset ? "HttpServer drain closes safely when an early timer cannot rearm"
                            : "HttpServer early timer wakeup preserves the original drain deadline");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    httpserver_tstate_t *ts     = tunnelGetState(fixture.http);
    ts->close_drain_timeout_ms  = 1002; /* Model 2 ms of actual elapsed time before arming the coarse timer. */
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    tunnelCloseFrom(fixture.next, fixtureServiceLine(&fixture), NULL);
    fixtureAdvanceTo(&fixture, now_us + 2000);
    httpserver_lstate_t *ls       = lineGetState(fixture.line, fixture.http);
    const uint64_t       deadline = ls->close_drain_deadline_ms;
    twfRequire(ls->close_drain_timer->next_timeout < deadline * 1000, "fixture did not exercise coarse timer rounding");
    refuse_timer_reset = refuse_reset;
    fixtureAdvanceTo(&fixture, ls->close_drain_timer->next_timeout + 1);
    twfRequireEqualU32(timer_reset_calls, 1, "early drain wakeup did not try to reset its timer");
    if (! refuse_reset)
    {
        twfRequire(ls->close_drain_deadline_ms == deadline && ls->close_drain_timer != NULL &&
                       fixture.trace.prev_finish == 0 && wloopNTimers(fixture.env.loop) == 1,
                   "early wakeup ended the drain or moved its deadline");
        twfRequire(timer_reset_ms == deadline - wloopNowMonotonicMS(fixture.env.loop),
                   "early wakeup did not rearm only the remaining time");
        fixtureAdvanceTo(&fixture, deadline * 1000 + 1000);
    }
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void caseHttp2DrainTimerRefusal(void)
{
    twfSetCase("HttpServer closes a blocked final response when timer admission is refused");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    refuse_timer_add            = true;
    fixtureFinishService(&fixture);
    twfRequireEqualU32(timer_add_calls, 1, "blocked final response did not attempt to arm a deadline");
    fixtureRequireDrainClosed(&fixture, initial_refc);
    fixtureTeardown(&fixture);
}

static void caseHttp2QuiescedDrainCleanup(void)
{
    twfSetCase("HttpServer quiesced drain timer is reclaimed when its carrier owner drains");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);
    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    fixtureFinishService(&fixture);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(ls->close_drain_timer != NULL, "blocked response did not retain a timer before quiescence");
    wloopCloseNormalAdmission(fixture.env.loop);
    wloopQuiesceNormalWork(fixture.env.loop);
    twfRequire(ls->close_drain_timer->quiesced, "quiescence did not detach the drain timer callback");
    tunnelCloseFrom(fixture.prev, fixture.line, NULL);
    twfRequireLineStateZeroed(fixture.line, fixture.http, "carrier drain retained the quiesced timer or HTTP/2 state");
    twfRequireEqualText(fixture.trace.seq, "", "quiesced cleanup reflected Finish toward a finished direction");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "quiesced cleanup leaked a line reference");
    fixtureTeardown(&fixture);
}

static void caseHttp2CallbacksInitializedAtConstruction(const char *version)
{
    twfSetCase("HttpServer initializes its HTTP/2 callback table before worker publication");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, kTestLargeBufferSize, 0);
    cJSON *settings = cJSON_CreateObject();
    cJSON_AddStringToObject(settings, "http-version", version);
    cJSON *headers = cJSON_AddObjectToObject(settings, "headers");
    for (unsigned i = 0; i < 30; ++i)
    {
        char name[16];
        snprintf(name, sizeof(name), "x-test-%u", i);
        cJSON_AddStringToObject(headers, name, "value");
    }
    const bool custom_limit = strcmp(version, "both") == 0;
    if (custom_limit)
        cJSON_AddItemToObject(settings, "http2-data-limit", cJSON_CreateInt64(2 * 1024 * 1024));
    node_t node = {.node_settings_json = settings};

    const unsigned before = http2_callback_setter_calls;
    tunnel_t      *http   = httpserverTunnelCreate(&node);
    twfRequire(http != NULL, "HTTP/2-capable server construction failed");
    httpserver_tstate_t *ts = tunnelGetState(http);
    twfRequire(ts->cbs != NULL, "server construction did not allocate its HTTP/2 callback table");
    twfRequire(ts->h2_limits.stream_window == 6291456 && ts->h2_limits.connection_window == 6291456,
               "server must grant 6 MiB of stream and connection credit by default");
    twfRequire(ts->h2_headers.count == 31, "server lost a configured response header");
    twfRequireEqualU32(ts->h2_limits.data_limit,
                       (custom_limit ? 2U : 16U) * 1024 * 1024,
                       "server construction chose the wrong HTTP/2 DATA limit");
    twfRequireEqualU32(http2_callback_setter_calls - before,
                       5,
                       "server construction did not register every HTTP/2 callback exactly once");

    httpserverTunnelDestroy(http, wwLifecycleStartupRollback());
    cJSON_Delete(settings);
    twfWorkerEnvTeardown(&env);
}

static void caseHttp2UpgradeKeepsCallbacksImmutable(void)
{
    twfSetCase("HttpServer h2c upgrade reads the already-published HTTP/2 callback table");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixture.prev->fnPayloadD = discardSetupWire;
    fixtureStartCapable(&fixture, kHttpVersionModeBoth);
    forced_send_chunk_size          = kTestLargeBufferSize;
    httpserver_tstate_t *ts         = tunnelGetState(fixture.http);
    ts->enable_upgrade              = true;
    ts->h2_limits.connection_window = 2097152;
    const unsigned before           = http2_callback_setter_calls;

    static const char request[] = "GET / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                                  "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n";
    sbuf_t           *buf       = bufferpoolGetBestFit(fixture.env.pool, sizeof(request) - 1, 0);
    sbufWriteLarge(buf, request, sizeof(request) - 1);
    sbufSetLength(buf, sizeof(request) - 1);
    tunnelUpstreamPayload(fixture.http, fixture.line, buf);

    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(lineIsAlive(fixture.line) && ls->session != NULL && ls->runtime_proto == kHttpServerRuntimeHttp2,
               "h2c upgrade did not create its HTTP/2 session");
    twfRequireEqualU32(nghttp2_session_get_local_window_size(ls->session), 2097152, "h2c lost connection credit");
    twfRequireEqualU32(http2_callback_setter_calls, before, "h2c upgrade changed the shared callback table");
    tunnelCloseFrom(fixture.prev, fixture.line, NULL);
    fixtureTeardown(&fixture);
}

static void caseHttp2ResponseLimit(bool partial)
{
    twfSetCase(partial ? "HttpServer charges a partial and queued DATA provider until buffer release"
                       : "HttpServer refuses an over-limit response without retaining it");
    httpserver_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureQueueBlockedResponse(&fixture);

    const uint32_t limit = 16 * 1024 * 1024;
    if (partial)
    {
        httpserver_lstate_t *ls            = lineGetState(fixture.line, fixture.http);
        const size_t         active_charge = h2DataRetainedCharge(&ls->h2_data);
        fixtureIncreaseResponseWindow(&fixture, 7);
        twfRequire(h2DataPendingBytes(&ls->h2_data) == kHttp2BodySize - 7 &&
                       h2DataRetainedCharge(&ls->h2_data) == active_charge,
                   "partial response consumption released retained storage");

        const size_t capacity = limit - active_charge - sizeof(sbuf_t) - kSbufAllocationAlignment;
        sbuf_t      *pending  = bufferpoolGetBestFit(fixture.env.pool, capacity, 0);
        sbufSetLength(pending, 1);
        sbufWrite(pending, "x", 1);
        tunnelDownstreamPayload(fixture.http, fixture.service, pending);
        twfRequire(lineIsAlive(fixture.line) && h2DataRetainedCharge(&ls->h2_data) == limit &&
                       h2DataPendingBytes(&ls->h2_data) == kHttp2BodySize - 6,
                   "response admission rejected the inclusive charge limit");
    }

    tunnelDownstreamPayload(fixture.http, fixture.service, fixturePayload(&fixture, partial ? 1 : limit + 1));
    twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1 && fixture.trace.next_finish == 0,
               "response limit did not close the wire and defer its separate service");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "response limit retained HTTP/2 wire state");
    twfRequireNoLeakedBuffers();
    fixtureAdvanceTo(&fixture, now_us);
    twfRequire(! lineIsAlive(fixture.service) && fixture.trace.next_finish == 1,
               "response limit did not settle the service exactly once");
    fixtureTeardown(&fixture);
}

int main(void)
{
    caseHttp2ResponsePressure();
    caseHttp2CallbacksInitializedAtConstruction("2");
    caseHttp2CallbacksInitializedAtConstruction("both");
    caseHttp2UpgradeKeepsCallbacksImmutable();
    caseWebSocketPeerClose(0, false);
    caseWebSocketPeerClose(1, false);
    caseWebSocketPeerClose(4, false);
    caseWebSocketPeerClose(0, true);
    caseWebSocketPeerCloseDuringData();
    caseServiceFinishesBeforeConnect(true, false);
    caseServiceFinishesBeforeConnect(false, false);
    caseServiceFinishesBeforeConnect(false, true);
    caseServiceFinishesBeforeDetection(false, false);
    caseServiceFinishesBeforeDetection(true, false);
    caseServiceFinishesBeforeDetection(true, true);
    caseFullGreetingBeforeDetection();
    caseBadRequestClosesWire(false);
    caseBadRequestClosesWire(true);
    caseWebSocketPongClosesWire();
    caseWebSocketDataWithoutHeadroom();
    caseFragmentedHttp2Preface();
    caseNestedHttp2Response();
    caseCapableInitPublishesOwnedServiceContext(kHttpVersionModeHttp2);
    caseCapableInitPublishesOwnedServiceContext(kHttpVersionModeBoth);
    caseCapableInitRefusesStoppedWorker();
    caseServiceFinishesDuringInit();
    caseWireFinishThenIndependentServiceFinish();
    caseRefusedSiblingTimerSettlesAtStop();
    caseDeferredWireClosesHandOffToStop();
    caseFinishDuringFirstFinalChunkStopsRemainingOutput();
    caseHttp2FinishDuringActiveProvider(false);
    caseHttp2FinishDuringActiveProvider(true);
    caseHttp2DiscardsRequestAfterServiceFinish(true, false);
    caseHttp2DiscardsRequestAfterServiceFinish(false, false);
    caseHttp2DiscardsRequestAfterServiceFinish(false, true);
    caseHttp2FinishReleasesCarrier(kCarrierReleasesCredit);
    caseHttp2FinishReleasesCarrier(kCarrierClosesOnResume);
    caseHttp2FinishReleasesCarrier(kCarrierAlreadyResumed);
    caseHttp2FinishReleasesCarrier(kCarrierWithholdsCredit);
    caseHttp2CarrierFinishWhileResponseBlocked();
    caseHttp2ResetWhileResponseBlocked();
    caseHttp2GracefulGoAwayPreservesAcceptedResponse();
    caseHttp2DrainDeadlineWithoutInput();
    caseHttp2DrainProgressDoesNotExtendDeadline();
    caseHttp2DrainExpiresDuringFinalOutput();
    caseHttp2DrainEarlyTimer(false);
    caseHttp2DrainEarlyTimer(true);
    caseHttp2DrainTimerRefusal();
    caseHttp2QuiescedDrainCleanup();
    caseHttp2ResponseLimit(false);
    caseHttp2ResponseLimit(true);
    return 0;
}
