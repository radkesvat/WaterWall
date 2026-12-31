/*
 * Covers: HttpClient's bounded HTTP/1 chunks and Chrome-reference HTTP/2 startup/DATA framing.
 * Setup: Production constructor and callbacks, worker-zero pools, captured next-neighbour buffers,
 *        an nghttp2 peer, one-line streams and independent stay-alive sessions.
 * Checks: Exact framing/payload bytes, settings and windows, one request stream, WebSocket/h2c
 *         negotiation and Close ordering, nested-payload FIFO order, custom-upgrade handoff and refusal,
 *         readiness/provider limits, reentrant Finish, retained uploads, fixed deadlines,
 *         timer refusal/quiescence, stay-alive teardown, pressure, cancellation and exact line ownership.
 * Limits: No TLS record, network-packet, browser traffic timing, or multi-stream equivalence claims.
 * CTest: waterwall.httpclient_wire_profile_unit
 */
#include "HttpClient/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wfrand.h"
#include "wloop_internal.h"

enum
{
    kWireCapacity = 256 * 1024,
    kMaxWrites    = 256,
    kH1BodyLimit  = 16372,
    kH2BodyLimit  = 16375,
    kLargeBody    = 65536,
};

static const uint8_t kChromeSettings[] = {
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, /* HEADER_TABLE_SIZE = 65536 */
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00, /* ENABLE_PUSH = 0 */
    0x00, 0x04, 0x00, 0x60, 0x00, 0x00, /* INITIAL_WINDOW_SIZE = 6 MiB */
    0x00, 0x06, 0x00, 0x04, 0x00, 0x00, /* MAX_HEADER_LIST_SIZE = 256 KiB */
};
static const uint8_t kConnectSetting[] = {0x00, 0x08, 0x00, 0x00, 0x00, 0x01};
static const char    kPreface[]        = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

typedef struct fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    cJSON           *settings;
    node_t           node;
    tunnel_t        *prev, *http, *next;
    line_t          *line, *carrier;
    tunnel_chain_t  *chain;
    uint8_t          wire[kWireCapacity];
    uint32_t         lengths[kMaxWrites];
    size_t           wire_length, writes, peer_offset;
    bool             nested_payload, finish_first, pause_on_next_output;
    bool             h2_startup_payload;
    bool             h2_finish_during_data, cancel_second, block_first;
    bool             custom_startup_reply, raw_up_reentry, raw_down_reentry, raw_down_finish;
    bool             pending_refill, expire_drain_output;
    nghttp2_session *peer;
    size_t           received_body;
    unsigned         extra_headers;
    bool             explicit_authority;
    unsigned         request_streams, end_streams;
} fixture_t;

static fixture_t                 *active;
static uint64_t                   now_us;
static unsigned                   timer_add_calls;
static bool                       request_stop_before_timer_add, refuse_timer_add;
static nghttp2_session_callbacks *published_callbacks;

/* Session creation may read the published node table, but must never rewrite it.
 * Peer sessions in this fixture own different, unpublished callback tables. */
#define CHECK_IMMUTABLE_CALLBACK_SETTER(name, callback_type)                                                           \
    void __real_##name(nghttp2_session_callbacks *, callback_type);                                                    \
    void __wrap_##name(nghttp2_session_callbacks *, callback_type);                                                    \
    void __wrap_##name(nghttp2_session_callbacks *callbacks, callback_type callback)                                   \
    {                                                                                                                  \
        twfRequire(callbacks != published_callbacks, "HttpClient changed its published HTTP/2 callback table");        \
        __real_##name(callbacks, callback);                                                                            \
    }

CHECK_IMMUTABLE_CALLBACK_SETTER(nghttp2_session_callbacks_set_on_header_callback, nghttp2_on_header_callback)
CHECK_IMMUTABLE_CALLBACK_SETTER(nghttp2_session_callbacks_set_on_data_chunk_recv_callback,
                                nghttp2_on_data_chunk_recv_callback)
CHECK_IMMUTABLE_CALLBACK_SETTER(nghttp2_session_callbacks_set_on_frame_recv_callback, nghttp2_on_frame_recv_callback)
CHECK_IMMUTABLE_CALLBACK_SETTER(nghttp2_session_callbacks_set_on_stream_close_callback,
                                nghttp2_on_stream_close_callback)
CHECK_IMMUTABLE_CALLBACK_SETTER(nghttp2_session_callbacks_set_on_frame_send_callback, nghttp2_on_frame_send_callback)

#undef CHECK_IMMUTABLE_CALLBACK_SETTER

uint64_t __wrap_getHRTimeUs(void);
uint64_t __wrap_getHRTimeUs(void)
{
    return now_us;
}

wtimer_t *__real_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *, wtimer_cb, uint32_t, uint32_t);
wtimer_t *__wrap_wtimerAdd(wloop_t *loop, wtimer_cb callback, uint32_t timeout_ms, uint32_t repeat)
{
    ++timer_add_calls;
    if (refuse_timer_add)
        return NULL;
    if (request_stop_before_timer_add)
    {
        twfRequire(! wloopIsQuiescing(loop), "timer seam must run within the active owner phase");
        wloopRequestQuiesce(loop);
    }
    return __real_wtimerAdd(loop, callback, timeout_ms, repeat);
}

static void captureInit(tunnel_t *next, line_t *line)
{
    twfNextInit(next, line);
    active->carrier = line;
    if (active->custom_startup_reply)
        twfRequire(! tunnelConsumerPaused(next, line, false), "upgrade inherited a read hold before negotiation");
    if (line != active->line)
    {
        const httpclient_lstate_t *app = lineGetState(active->line, active->http);
        twfRequire(! app->receive.wire && ! app->pending_up.budget && ! app->receive.h2_chunks.q.cbuf,
                   "stay-alive application allocated a second set of HTTP queues");
        routing_context_t *routing = lineGetRoutingContext(line);
        twfRequire(routing->src_ctx.port == 12345 && routing->dest_ctx.port == 23456 &&
                       routing->local_listener_port == 34567 && routing->peer_source_port == 45678 &&
                       ip_addr_cmp(&routing->src_ctx.ip_address, &active->line->routing_context.src_ctx.ip_address) &&
                       ip_addr_cmp(&routing->dest_ctx.ip_address, &active->line->routing_context.dest_ctx.ip_address),
                   "carrier Init lost routing context or source-port metadata");
        twfRequire(routing->dest_ctx.domain &&
                       routing->dest_ctx.domain != active->line->routing_context.dest_ctx.domain &&
                       ! routing->dest_ctx.domain_resolved && strcmp(routing->dest_ctx.domain, "destination.test") == 0,
                   "carrier lost the independent observed destination name");
        twfRequire(lineHasAuthenticatedCredentials(line, "fixture-user", "fixture-password"),
                   "carrier Init lost application authentication markers");
        lineRef(line); /* Inspect the owned carrier after HttpClient destroys it. */
    }
}

static sbuf_t *textPayload(fixture_t *f, const char *text)
{
    uint32_t length = (uint32_t) strlen(text);
    sbuf_t  *buf    = bufferpoolGetBestFit(f->env.pool, length, kHttpClientRequiredPaddingLeft);
    sbufSetLength(buf, length);
    sbufWrite(buf, text, length);
    return buf;
}

static sbuf_t *chargedPayload(size_t charge, const char *text)
{
    sbuf_t *buf = httpTestChargedBuffer(charge);
    sbufSetLength(buf, (uint32_t) strlen(text));
    sbufWrite(buf, text, (uint32_t) strlen(text));
    return buf;
}

static input_result_t captureRawDown(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t    *buf = inputTake(input);
    fixture_t *f = active;
    twfRecordPrevPayload(prev, line, buf);
    if (f->raw_down_finish)
    {
        f->raw_down_finish = false;
        tunnelCloseFrom(prev, line);
        return kInputReady;
    }
    if (f->raw_down_reentry)
    {
        f->raw_down_reentry = false;
        twfRequire(tunnelIsEnabledForLine(f->http, line), "custom upgrade retired during downstream drain");
        tunnelUpstreamPayload(f->http, line, textPayload(f, "EF"));
        tunnelDownstreamPayload(f->http, line, textPayload(f, "tail"));
    }
    return kInputReady;
}

static void ownerFinish(tunnel_t *t, line_t *line)
{
    discard t;
    ++active->trace.prev_finish;
    discard line;
}

static sbuf_t *payload(fixture_t *f, uint32_t length, bool no_tail)
{
    sbuf_t *buf = bufferpoolGetBestFit(f->env.pool, length, kHttpClientRequiredPaddingLeft);
    if (no_tail)
    {
        uint32_t skip = sbufGetWritableCapacity(buf) - length;
        sbufSetLength(buf, skip);
        sbufShiftRight(buf, skip);
    }
    sbufSetLength(buf, length);
    for (uint32_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = (uint8_t) (i % 251);
    return buf;
}

static void captureWrite(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    fixture_t *f = active;
    discard    next;
    uint32_t   length = sbufGetLength(buf);
    twfRequire(f->writes < kMaxWrites && length <= kWireCapacity - f->wire_length, "capture overflow");
    f->lengths[f->writes++] = length;
    memoryCopy(f->wire + f->wire_length, sbufGetRawPtr(buf), length);
    f->wire_length += length;
    lineReuseBuffer(line, buf);
    if (f->expire_drain_output)
    {
        twfRequire(lineHasCloseDeadline(line) && f->wire[3] == NGHTTP2_DATA, "expiry missed the first DATA handoff");
        now_us                 = twfCloseDeadlineMS(line) * 1000;
        f->expire_drain_output = false;
    }
    else if (f->pending_refill)
    {
        f->pending_refill       = false;
        sbuf_t *refill          = chargedPayload(192, "nested!");
        twfRequire(lineQueuedCost(line, true).charge + sbufGetQueueCharge(refill) + tunnelQueuedEventSize() <=
                       kLinePayloadLimit,
                   "first write kept its dispatch charge");
        tunnelUpstreamPayload(f->http, f->line, refill);
        twfRequire(lineCanStartWork(line, f->http) && f->writes == 1 && tunnelPayloadPending(line, true),
                   "new input overtook the parked suffix or failed to reuse released capacity");
    }
    else if (f->h2_finish_during_data)
    {
        f->h2_finish_during_data = false;
        httpclient_lstate_t *ls  = lineGetState(line, f->http);
        twfRequire(f->writes == 1 && length == 9 + kH2BodyLimit && f->wire[3] == NGHTTP2_DATA,
                   "reentrant H2 close did not interrupt the first partial DATA provider read");
        twfRequire(ls->h2_data.active != NULL && ls->h2_data.head != NULL,
                   "reentrant H2 close did not retain both active and pending providers");
        twfRequireEqualU32(g_twf_buffers.live_count, 2, "H2 provider payloads were released before close");
        tunnelCloseFrom(next, line);
        twfRequire(! lineCanStartWork(line, next), "retired transport admitted independent work");
    }
    else if (f->custom_startup_reply)
    {
        f->custom_startup_reply = false;
        tunnelUpstreamPayload(f->http, line, textPayload(f, "Q"));
        tunnelDownstreamPayload(
            f->http,
            line,
            textPayload(f, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: unit\r\n\r\nS"));
        twfRequire(tunnelIsEnabledForLine(f->http, line), "custom upgrade retired inside its opening write");
    }
    else if (f->raw_up_reentry)
    {
        f->raw_up_reentry = false;
        twfRequire(tunnelIsEnabledForLine(f->http, line) && lineTunnelIsAttached(line, f->http),
                   "raw upgrade lost pressure handling during replay");
        tunnelUpstreamPayload(f->http, line, textPayload(f, "GH"));
        tunnelDownstreamPayload(f->http, line, textPayload(f, "last"));
    }
    else if (f->finish_first)
    {
        f->finish_first = false;
        tunnelCloseFrom(next, line);
    }
    else if (f->h2_startup_payload)
    {
        f->h2_startup_payload = false;
        tunnelUpstreamPayload(f->http, f->line, payload(f, 20000, false));
    }
    else if (f->nested_payload)
    {
        f->nested_payload = false;
        sbuf_t *nested    = bufferpoolGetBestFit(f->env.pool, 7, kHttpClientRequiredPaddingLeft);
        sbufSetLength(nested, 7);
        sbufWrite(nested, "nested!", 7);
        tunnelUpstreamPayload(f->http, f->line, nested);
    }
}

static input_result_t capture(tunnel_t *next, line_t *line, input_t *input)
{
    captureWrite(next, line, inputTake(input));
    return kInputReady;
}

static void setupFixture(fixture_t *f, const char *json)
{
    static char node_name[] = "http-wire-test";
    static char node_type[] = "HttpClient";
    memoryZero(f, sizeof(*f));
    active              = f;
    published_callbacks = NULL;
    now_us              = UINT64_C(1000123456);
    timer_add_calls               = 0;
    request_stop_before_timer_add = refuse_timer_add = false;
    twfWorkerEnvSetup(&f->env, 65536, 96);
    f->settings = cJSON_Parse(json);
    twfRequire(f->settings != NULL, "invalid fixture settings");
    f->node = (node_t) {.name = node_name, .type = node_type, .node_settings_json = f->settings};
    f->prev = twfCreatePrevTunnel(&f->trace);
    f->http = httpclientTunnelCreate(&f->node);
    f->next = twfCreateNextTunnel(&f->trace);
    twfRequire(f->http != NULL, "HttpClient construction failed");
    published_callbacks = ((httpclient_tstate_t *) tunnelGetState(f->http))->cbs;
    f->prev->fnFinishD  = ownerFinish;
    f->next->fnPayloadU = capture;
    f->next->fnInitU    = captureInit;
    tunnelBind(f->prev, f->http);
    tunnelBind(f->http, f->next);
    f->chain                   = httpTestChain(f->http);
    f->line                    = httpTestLine(f->prev);
    routing_context_t *routing = lineGetRoutingContext(f->line);
    twfRequire(addresscontextSetIpAddressPortProtocol(&routing->src_ctx, "127.0.0.9", 12345, IPPROTO_TCP) &&
                   addresscontextSetIpAddressPortProtocol(&routing->dest_ctx, "127.0.0.10", 23456, IPPROTO_TCP),
               "fixture routing context initialization failed");
    twfRequire(addresscontextSetObservedDomain(&routing->dest_ctx, (const uint8_t *) "destination.test", 16),
               "failed to install the observed destination name");
    routing->dest_ctx.domain_resolved = false;
    routing->local_listener_port = 34567;
    routing->peer_source_port    = 45678;
    lineAddAuthenticatedCredentials(f->line, "fixture-user", "fixture-password");
}

static void setupWithStartupAction(fixture_t *f, const char *json, unsigned action)
{
    setupFixture(f, json);
    f->h2_startup_payload   = action == 1;
    f->finish_first         = action == 2;
    f->custom_startup_reply = action == 3;
    if (f->custom_startup_reply)
        tunnelHoldPressure(f->prev, f->line, false);
    tunnelNextUpstreamInit(f->prev, f->line);
    const httpclient_tstate_t *settings = tunnelGetState(f->http);
    twfRequire((f->carrier != f->line) == httpclientUsesOwnedCarrier(settings),
               "HttpClient did not select the configured wire lifetime");
    twfRequire(lineIsAlive(f->line) == (action != 2), "startup callback did not preserve the expected line lifetime");
}

static void setup(fixture_t *f, const char *json)
{
    setupWithStartupAction(f, json, 0);
}

static void resetWire(fixture_t *f)
{
    f->wire_length = f->writes = f->peer_offset = 0;
}

static void teardown(fixture_t *f)
{
    if (lineCanStartWork(f->carrier, f->next))
        tunnelCloseFrom(f->next, f->carrier);
    if (lineCanStartWork(f->line, f->prev))
        tunnelCloseFrom(f->prev, f->line);
    httpTestSettle(f->env.loop);
    twfReleaseObservedLine(f->line);
    if (f->carrier != f->line)
        twfReleaseObservedLine(f->carrier);
    if (f->peer != NULL)
        nghttp2_session_del(f->peer);
    twfRequireNoLeakedBuffers();
    twfRequire(twfComponentTimers(f->env.loop) == 0, "HttpClient retained a drain timer");
    twfChainDestroy(f->chain);
    httpclientTunnelDestroy(f->http, wwLifecycleStartupRollback());
    tunnelDestroy(f->prev);
    tunnelDestroy(f->next);
    cJSON_Delete(f->settings);
    twfWorkerEnvTeardown(&f->env);
    active = NULL;
}

static void caseOwnedTransportInitAfterWorkerStop(bool split)
{
    twfSetCase(split ? "HttpClient refuses split creation after component WorkerStop"
                     : "HttpClient refuses HTTP/2 carrier creation after component WorkerStop");
    fixture_t f;
    setupFixture(&f,
                 split ? "{\"host\":\"unit.test\",\"http-version\":1,\"http1-mode\":\"split\"}"
                       : "{\"host\":\"unit.test\",\"http-version\":2,\"stay-alive\":true}");
    /* Exercise component refusal while WW can still admit Init. */
    f.http->onWorkerStop(f.http, 0, wwLifecycleProcessShutdown());
    tunnelNextUpstreamInit(f.prev, f.line);
    httpclient_tstate_t *ts = tunnelGetState(f.http);
    twfRequire(! lineIsAlive(f.line) && f.carrier == NULL && f.trace.next_init == 0 && f.trace.next_finish == 0 &&
                   f.trace.prev_finish == 1 && ! f.line->aborting && ts->workers[0].owned_lines == NULL,
               "late Init published a transport after component Stop");
    f.carrier = f.line;
    wloopRequestQuiesce(f.env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(f.env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    f.http->onWorkerStop(f.http, 0, wwLifecycleProcessShutdown());
    teardown(&f);
}

static void checkChunks(const fixture_t *f, uint32_t body_length, bool nested)
{
    size_t wire_offset = 0, body_offset = 0;
    for (size_t i = 0; i < f->writes; ++i)
    {
        const uint8_t *wire   = f->wire + wire_offset;
        uint32_t       length = f->lengths[i], chunk = 0, prefix = 0;
        while (prefix < length && wire[prefix] != '\r')
        {
            uint8_t  c     = wire[prefix++];
            unsigned digit = c >= '0' && c <= '9'   ? c - '0'
                             : c >= 'a' && c <= 'f' ? c - 'a' + 10
                             : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                                    : 16;
            twfRequire(digit < 16 && prefix <= 8, "invalid chunk size prefix");
            chunk = chunk * 16 + digit;
        }
        twfRequire(prefix > 0 && prefix + 2 <= length && wire[prefix] == '\r' && wire[prefix + 1] == '\n',
                   "split or absent chunk prefix");
        prefix += 2;
        twfRequire(chunk > 0 && chunk <= kH1BodyLimit && prefix + chunk + 2 == length,
                   "output is not one complete bounded chunk");
        twfRequire(wire[length - 2] == '\r' && wire[length - 1] == '\n', "chunk tail separated from body");
        for (uint32_t j = 0; j < chunk; ++j, ++body_offset)
        {
            twfRequire(body_offset < body_length + (nested ? 7U : 0U), "chunk body exceeds submitted bytes");
            uint8_t expected = body_offset < body_length ? (uint8_t) (body_offset % 251)
                                                         : (uint8_t) "nested!"[body_offset - body_length];
            twfRequire(body_offset < body_length + (nested ? 7U : 0U) && wire[prefix + j] == expected,
                       "chunking changed payload bytes or nested FIFO order");
        }
        wire_offset += length;
    }
    twfRequire(body_offset == body_length + (nested ? 7U : 0U), "chunking lost payload bytes");
    twfRequire(wire_offset == f->wire_length, "unaccounted chunk bytes");
}

static void submitPayloadFromEst(tunnel_t *prev, line_t *line)
{
    twfPrevEst(prev, line);
    tunnelNextUpstreamPayload(prev, line, textPayload(active, "first"));
}

static void establishDuringInit(tunnel_t *next, line_t *line)
{
    captureInit(next, line);
    tunnelPrevDownstreamEst(next, line);
}

static void caseHttp1PayloadFromInit(void)
{
    twfSetCase("HttpClient H1 drains synchronous Init/Est payload after its request header without a response");
    fixture_t f;
    setupFixture(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    f.prev->fnEstD  = submitPayloadFromEst;
    f.next->fnInitU = establishDuringInit;
    tunnelNextUpstreamInit(f.prev, f.line);

    twfRequireEqualU32(f.trace.prev_est, 1, "HttpClient delayed or duplicated startup Est");
    twfRequire(f.wire_length < sizeof(f.wire), "startup capture has no terminator room");
    f.wire[f.wire_length] = '\0';
    const char *body      = strstr((const char *) f.wire, "\r\n\r\n");
    twfRequire(body != NULL, "HttpClient did not finish its opening request header");
    body += 4;
    twfRequire(strcmp(body, "5\r\nfirst\r\n") == 0,
               "HttpClient stranded Init/Est payload until a response instead of sending it after the request header");
    httpclient_lstate_t *ls = lineGetState(f.line, f.http);
    twfRequire(bufferqueueGetEntryCount(&ls->pending_up) == 0, "startup body retained a pending reservation");
    teardown(&f);
}

static void finishDirectFromPause(tunnel_t *prev, line_t *line)
{
    twfRequire(tunnelConsumerPaused(prev, line, true), "upload did not pause the application");
    tunnelCloseFrom(prev, line);
    twfRequire(! lineCanStartWork(line, prev), "closing source still admitted work");
}

static input_result_t pauseFirstUpload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    captureWrite(next, line, buf);
    if (active->writes == 1)
    {
        if (active->block_first)
            tunnelHoldUpstreamInput(next, line);
        else
            tunnelHoldPressure(next, line, true);
    }
    if (active->cancel_second && active->writes == 2)
        tunnelCloseFrom(next, line);
    return kInputReady;
}

static void caseFinishDuringCompleteHeader(void)
{
    twfSetCase("HttpClient application Finish during the complete opening header drains startup bytes");
    fixture_t f;
    setupFixture(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    f.prev->fnEstD     = submitPayloadFromEst;
    f.next->fnInitU    = establishDuringInit;
    f.next->fnPayloadU = pauseFirstUpload;
    f.nested_payload   = true;
    tunnelNextUpstreamInit(f.prev, f.line);
    finishDirectFromPause(f.prev, f.line);
    const char *separator = strstr((const char *) f.wire, "\r\n\r\n");
    /* The same-direction header callback injects its payload before the
     * queued reverse Est can trigger a second submission from the source. */
    twfRequire(separator != NULL && strcmp(separator + 4, "7\r\nnested!\r\n5\r\nfirst\r\n0\r\n\r\n") == 0,
               "application Finish overtook startup bytes or omitted the terminal chunk");
    twfRequire(! lineIsAlive(f.line) && f.trace.next_finish == 1 && f.trace.prev_finish == 0,
               "opening header Finish did not settle the wire once");
    teardown(&f);
}

static void caseFinishDuringUpload(bool cancel)
{
    twfSetCase(cancel ? "HttpClient transport Finish stops a nested upload drain"
                      : "HttpClient application Finish drains the active chunk suffix before nested input");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    resetWire(&f);
    f.cancel_second    = cancel;
    f.next->fnPayloadU = pauseFirstUpload;
    f.nested_payload   = true;
    tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, cancel ? kLargeBody : kH1BodyLimit + 1, true));
    if (! cancel)
        finishDirectFromPause(f.prev, f.line);
    twfRequire(! lineIsAlive(f.line) && f.trace.next_finish == (cancel ? 0U : 1U) &&
                   f.trace.prev_finish == (cancel ? 1U : 0U),
               "active upload Finish did not settle the wire once");
    if (cancel)
        checkChunks(&f, 2 * kH1BodyLimit, false);
    else
    {
        twfRequire(f.writes == 4 && f.lengths[3] == 5 && memcmp(f.wire + f.wire_length - 5, "0\r\n\r\n", 5) == 0,
                   "terminal chunk overtook the upload suffix or the queued input");
        --f.writes;
        f.wire_length -= 5;
        checkChunks(&f, kH1BodyLimit + 1, true);
    }
    teardown(&f);
}

static void acceptWebSocket(fixture_t *f)
{
    httpclient_lstate_t *ls = lineGetState(f->line, f->http);
    char                 accept[128], reply[256];
    httpBuildWebSocketAccept(ls->websocket_key, accept, sizeof(accept));
    snprintf(reply,
             sizeof(reply),
             "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
             "Upgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n",
             accept);
    tunnelPrevDownstreamPayload(f->next, f->line, textPayload(f, reply));
}

static void caseFinishDuringWebSocketReplay(bool resume)
{
    twfSetCase("HttpClient WebSocket Finish follows every parked application frame");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1,\"websocket\":true}");
    resetWire(&f);
    f.block_first      = true;
    f.next->fnPayloadU = pauseFirstUpload;
    tunnelNextUpstreamPayload(f.prev, f.line, textPayload(&f, "A"));
    tunnelNextUpstreamPayload(f.prev, f.line, textPayload(&f, "B"));
    acceptWebSocket(&f);
    twfRequire(f.writes == 1 && (f.wire[6] ^ f.wire[2]) == 'A' && tunnelPayloadPending(f.line, true),
               "late Pause failed to block the second WebSocket upload");
    if (! resume)
    {
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(lineIsAlive(f.line) && lineHasCloseDeadline(f.line) && f.writes == 1 && ! f.trace.next_finish,
                   "Finish passed the blocked WebSocket frame");
    }
    tunnelReleaseUpstreamInput(f.next, f.line);
    if (resume)
        tunnelCloseFrom(f.prev, f.line);
    httpTestSettle(f.env.loop);
    twfRequire(f.writes == 3 && f.wire_length == 20 && (f.wire[13] ^ f.wire[9]) == 'B' && f.wire[14] == 0x88 &&
                   f.wire[15] == 0x80,
               "WebSocket Close passed or lost a parked frame");
    twfRequire(! lineIsAlive(f.line) && f.trace.next_finish == 1 && f.trace.prev_finish == 0,
               "WebSocket replay Finish did not settle the wire once");
    teardown(&f);
}

static void caseHttp1Chunks(uint32_t length, bool no_tail)
{
    twfSetCase("HttpClient complete bounded H1 chunk callbacks");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    resetWire(&f);
    tunnelUpstreamPayload(f.http, f.line, payload(&f, length, no_tail));
    twfRequire(f.writes == (length + kH1BodyLimit - 1U) / kH1BodyLimit, "wrong H1 chunk count");
    checkChunks(&f, length, false);
    resetWire(&f);
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(f.writes == 1 && f.wire_length == 5 && memoryCompare(f.wire, "0\r\n\r\n", 5) == 0,
               "Finish did not emit exactly one complete terminal chunk");
    twfRequire(f.trace.next_finish == 1 && f.trace.prev_finish == 0,
               "Finish reflected or failed to close its next direction");
    teardown(&f);
}

static void caseHttp1NestedPayload(void)
{
    twfSetCase("HttpClient H1 nested payload waits for the original body");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    resetWire(&f);
    f.nested_payload = true;
    tunnelUpstreamPayload(f.http, f.line, payload(&f, kLargeBody, true));
    twfRequire(lineIsAlive(f.line), "nested H1 payload closed the line");
    checkChunks(&f, kLargeBody, true);
    teardown(&f);
}

static void caseHttp1FinishDuringBody(void)
{
    twfSetCase("HttpClient H1 first-chunk Finish releases original remainder");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1}");
    resetWire(&f);
    f.finish_first = true;
    tunnelUpstreamPayload(f.http, f.line, payload(&f, kLargeBody, true));
    twfRequire(! lineIsAlive(f.line), "fixture owner did not close the line");
    twfRequire(f.writes == 1 && f.trace.prev_finish == 1 && f.trace.next_finish == 0,
               "body output continued or Finish reflected after reentrant close");
    twfRequireNoLeakedBuffers();
    teardown(&f);
}

static void setupPending(fixture_t *f, unsigned mode)
{
    const char *profiles[] = {
        "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true,\"upgrade-protocol\":\"unit\"}",
        "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true}",
        "{\"host\":\"unit.test\",\"http-version\":1,\"websocket\":true}",
        "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true}",
        "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"stay-alive\":true}"};
    setup(f, profiles[mode]);
    resetWire(f);
}

static void casePendingLimits(unsigned mode, bool charge_limit)
{
    twfSetCase(charge_limit ? "HttpClient readiness rejects excess allocation charge, including empty input"
                            : "HttpClient readiness admits exact byte limit and closes on one excess byte");
    fixture_t f;
    setupPending(&f, mode);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    const bool           parked  = ! httpclientUsesHttp2(tunnelGetState(f.http));
    const bool           carrier = f.line != f.carrier;
    /* H1 startup parks at admission. Direct h2c and extended CONNECT
     * keep delivered items in WW until negotiation or deferred Finish.
     * Only the separate stay-alive carrier owns a private reservation. */
    sbuf_t      *first  = charge_limit ? chargedPayload(parked    ? httpTestAvailableCharge(f.line)
                                                  : carrier ? kHttpClientPendingMaxCharge
                                                            : 192,
                                                  "")
                                       : payload(&f, kHttpClientPendingMaxBytes, false);
    const size_t charge = sbufGetQueueCharge(first);
    if (charge_limit && ! parked && ! carrier)
        twfRequire(lineTryRebindBudget(f.http, f.line, true, NULL, charge + tunnelInputSegmentSize()),
                   "could not set exact startup charge");
    tunnelUpstreamPayload(f.http, f.line, first);
    twfRequire(lineIsAlive(f.line) && ! f.writes, "exact readiness limit failed before handoff");
    if (! carrier)
    {
        twfRequire(! tunnelDispatchHasRunnableEntries(f.line) &&
                       (parked ? tunnelReceiverPayloadPending(f.http, f.line, true)
                               : tunnelInputHasItem(f.http, f.line, true)),
                   "direct startup lost or prematurely replayed input");
        twfRequire(! bufferqueueGetEntryCount(&ls->pending_up), "direct startup created a second FIFO");
        bufferbudgetAssertEmpty(&ls->pending_up_budget);
        if (! parked && charge_limit)
            twfRequire(lineInputCost(f.line, true).charge == charge + tunnelInputSegmentSize(),
                       "direct startup lost its input or descriptor charge");
    }
    else
    {
        const buffer_budget_cost_t used = bufferbudgetGetUsage(&ls->pending_up_budget);
        twfRequire(bufferqueueGetEntryCount(&ls->pending_up) == 1 &&
                       used.bytes == (charge_limit ? 0 : kHttpClientPendingMaxBytes) && used.charge == charge,
                   "independent carrier did not reserve the accepted upload");
    }
    tunnelUpstreamPayload(f.http, f.line, textPayload(&f, charge_limit ? "" : "x"));
    if (! carrier && ! charge_limit)
    {
        const buffer_budget_cost_t used = lineInputCost(f.line, true);
        twfRequire(lineIsAlive(f.line) && used.bytes == kHttpClientPendingMaxBytes + 1,
                   "WW imposed a private protocol byte limit on direct input");
        twfRequire(lineTryRebindBudget(f.http, f.line, true, NULL, used.charge),
                   "could not fill startup input ceiling");
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "y"));
    }
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && f.writes == 0 && ! f.trace.prev_finish &&
                   ! f.trace.next_finish,
               "lost startup bytes ended as an orderly stream");
    twfRequireLineStateZeroed(f.line, f.http, "readiness refusal retained buffers or budget accounting");
    teardown(&f);
}

static void casePendingWebSocketReplay(bool finish)
{
    twfSetCase(finish ? "HttpClient readiness replay stops and releases its backlog after Finish"
                      : "HttpClient readiness replay preserves FIFO and reuses popped charge during nested input");
    fixture_t f;
    setupPending(&f, 2);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    tunnelUpstreamPayload(f.http, f.line, chargedPayload(192, "first!"));
    tunnelUpstreamPayload(f.http, f.line, chargedPayload(httpTestAvailableCharge(f.line), "second!"));
    twfRequire(tunnelReceiverPayloadPending(f.http, f.line, true), "handshake entered the application writer");
    f.pending_refill     = ! finish;
    f.finish_first       = finish;
    acceptWebSocket(&f);
    if (finish)
    {
        twfRequire(! lineIsAlive(f.line) && f.writes == 1 && f.trace.prev_finish == 1 && f.trace.next_finish == 0,
                   "readiness replay continued or reflected Finish after close");
        twfRequireLineStateZeroed(f.line, f.http, "readiness replay close retained its budget/state");
    }
    else
    {
        const char *expected[] = {"first!", "second!", "nested!"};
        twfRequire(f.writes == ARRAY_SIZE(expected), "readiness replay lost a queued WebSocket payload");
        size_t offset = 0;
        for (size_t i = 0; i < ARRAY_SIZE(expected); ++i)
        {
            const uint8_t *frame  = f.wire + offset;
            size_t         length = strlen(expected[i]);
            twfRequire(f.lengths[i] == length + 6 && frame[0] == 0x82 && frame[1] == (0x80 | length),
                       "readiness replay changed WebSocket framing");
            for (size_t j = 0; j < length; ++j)
                twfRequire((frame[6 + j] ^ frame[2 + (j % 4)]) == (uint8_t) expected[i][j],
                           "nested WebSocket input overtook older readiness data");
            offset += f.lengths[i];
        }
        twfRequire(! tunnelReceiverPayloadPending(f.http, f.line, true) && ! tunnelInputHasItem(f.http, f.line, true) &&
                       ! bufferqueueGetEntryCount(&ls->pending_up),
                   "completed HTTP/1 replay kept a backlog");
        bufferbudgetAssertEmpty(&ls->pending_up_budget);
    }
    teardown(&f);
}

static void casePendingManyBuffers(void)
{
    twfSetCase("HttpClient readiness limits bytes and charge rather than buffer count");
    fixture_t f;
    setupPending(&f, 0);
    for (unsigned i = 0; i < 32; ++i)
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, ""));
    twfRequire(lineIsAlive(f.line) && tunnelReceiverPayloadPending(f.http, f.line, true) && ! f.writes,
               "empty uploads escaped the startup block");
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(lineIsAlive(f.line) && lineHasCloseDeadline(f.line) && ! f.trace.next_finish && ! f.trace.prev_finish,
               "Finish overtook empty Payloads awaiting the Upgrade");
    tunnelFailLine(f.next, f.line);
    twfRequireLineStateZeroed(f.line, f.http, "readiness teardown retained queue accounting");
    teardown(&f);
}

static uint32_t read32(const uint8_t *data)
{
    return ((uint32_t) data[0] << 24) | ((uint32_t) data[1] << 16) | ((uint32_t) data[2] << 8) | data[3];
}

static size_t frameLength(const uint8_t *data)
{
    return ((size_t) data[0] << 16) | ((size_t) data[1] << 8) | data[2];
}

static int peerHeader(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name, size_t namelen,
                      const uint8_t *value, size_t valuelen, uint8_t flags, void *user)
{
    discard    session;
    discard    frame;
    discard    flags;
    fixture_t *f = user;
    if (namelen == 10 && memoryCompare(name, ":authority", 10) == 0)
        f->explicit_authority = valuelen == 13 && memoryCompare(value, "unit.test:443", 13) == 0;
    if (namelen == 4 && memoryCompare(name, "x-", 2) == 0)
        ++f->extra_headers;
    if (namelen == 6 && memoryCompare(name, "accept", 6) == 0)
    {
        twfRequire(valuelen == 10 && memoryCompare(value, "text/plain", 10) == 0, "wrong HTTP/2 Accept value");
        ++f->extra_headers;
    }
    return 0;
}

static int peerFrame(nghttp2_session *session, const nghttp2_frame *frame, void *user)
{
    discard    session;
    fixture_t *f = user;
    twfRequire(frame->hd.type != NGHTTP2_GOAWAY && frame->hd.type != NGHTTP2_RST_STREAM,
               "peer observed an unexpected stream/session close");
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST)
        ++f->request_streams;
    if ((frame->hd.type == NGHTTP2_DATA || frame->hd.type == NGHTTP2_HEADERS) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM))
        ++f->end_streams;
    return 0;
}

static int peerData(nghttp2_session *session, uint8_t flags, int32_t stream_id, const uint8_t *data, size_t length,
                    void *user)
{
    discard    session;
    discard    flags;
    fixture_t *f = user;
    twfRequire(stream_id == 1, "HttpClient opened a second request stream");
    for (size_t i = 0; i < length; ++i)
        twfRequire(data[i] == (uint8_t) ((f->received_body + i) % 251), "H2 DATA changed application bytes");
    f->received_body += length;
    return 0;
}

static void peerConsume(fixture_t *f)
{
    if (f->peer_offset < f->wire_length)
    {
        size_t length = f->wire_length - f->peer_offset;
        twfRequire(nghttp2_session_mem_recv2(f->peer, f->wire + f->peer_offset, length) == (nghttp2_ssize) length,
                   "peer rejected emitted H2 bytes");
        f->peer_offset = f->wire_length;
    }
}

static void peerPump(fixture_t *f)
{
    for (unsigned i = 0; i < 32; ++i)
    {
        peerConsume(f);
        const uint8_t *data   = NULL;
        nghttp2_ssize  length = nghttp2_session_mem_send2(f->peer, &data);
        twfRequire(length >= 0, "peer serialization failed");
        if (length == 0)
            return;
        sbuf_t *buffer = bufferpoolGetBestFit(f->env.pool, (uint32_t) length, 0);
        sbufSetLength(buffer, (uint32_t) length);
        sbufWrite(buffer, data, (uint32_t) length);
        tunnelDownstreamPayload(f->http, f->carrier, buffer);
        if (! lineIsAlive(f->carrier))
        {
            peerConsume(f);
            return;
        }
    }
    twfRequire(false, "unbounded H2 fixture control exchange");
}

static void createPeerWithWindows(fixture_t *f, uint32_t stream_window, bool manual_window_updates,
                                  bool increase_connection_window)
{
    nghttp2_session_callbacks *callbacks = NULL;
    twfRequire(nghttp2_session_callbacks_new(&callbacks) == 0, "peer callback allocation failed");
    nghttp2_session_callbacks_set_on_header_callback(callbacks, peerHeader);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, peerFrame);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, peerData);
    nghttp2_option *options = NULL;
    twfRequire(nghttp2_option_new(&options) == 0, "peer option allocation failed");
    nghttp2_option_set_no_auto_window_update(options, manual_window_updates);
    twfRequire(nghttp2_session_server_new2(&f->peer, callbacks, f, options) == 0, "peer allocation failed");
    nghttp2_option_del(options);
    nghttp2_session_callbacks_del(callbacks);
    const nghttp2_settings_entry settings[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, stream_window},
                                               {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 65536}};
    twfRequire(nghttp2_submit_settings(f->peer, NGHTTP2_FLAG_NONE, settings, ARRAY_SIZE(settings)) == 0,
               "peer settings failed");
    if (increase_connection_window)
        twfRequire(nghttp2_submit_window_update(f->peer, NGHTTP2_FLAG_NONE, 0, 1U << 20) == 0, "peer window failed");
    peerPump(f);
}

static void createPeerWithWindow(fixture_t *f, uint32_t stream_window, bool manual_window_updates)
{
    createPeerWithWindows(f, stream_window, manual_window_updates, true);
}

static void createPeer(fixture_t *f)
{
    createPeerWithWindow(f, 1U << 20, false);
}

static void checkStartup(const fixture_t *f, bool websocket)
{
    const uint32_t settings_length = sizeof(kChromeSettings) + (websocket ? sizeof(kConnectSetting) : 0);
    const uint32_t startup_length  = 24 + 9 + settings_length + 13;
    twfRequire(f->writes > 0 && f->lengths[0] == startup_length,
               "preface/SETTINGS/WINDOW_UPDATE were not one startup buffer");
    twfRequire(memoryCompare(f->wire, kPreface, 24) == 0, "invalid H2 connection preface");
    const uint8_t *settings = f->wire + 24;
    twfRequire(frameLength(settings) == settings_length && settings[3] == NGHTTP2_SETTINGS && settings[4] == 0 &&
                   read32(settings + 5) == 0,
               "invalid initial SETTINGS frame");
    twfRequire(memoryCompare(settings + 9, kChromeSettings, sizeof(kChromeSettings)) == 0,
               "Chrome SETTINGS values/order differ");
    if (websocket)
        twfRequire(memoryCompare(settings + 9 + sizeof(kChromeSettings), kConnectSetting, sizeof(kConnectSetting)) == 0,
                   "WebSocket CONNECT setting omitted");
    const uint8_t *window = settings + 9 + settings_length;
    twfRequire(frameLength(window) == 4 && window[3] == NGHTTP2_WINDOW_UPDATE && read32(window + 5) == 0 &&
                   read32(window + 9) == 15663105,
               "connection receive window is not 15 MiB");
    if (! websocket)
        twfRequire(f->writes >= 2 && f->wire[startup_length + 3] == NGHTTP2_HEADERS,
                   "request HEADERS were not separate from startup");
}

static void caseConfiguredHeaders(void)
{
    twfSetCase("HttpClient emits non-default authority ports and all configured HTTP/2 fields");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":1,\"scheme\":\"https\",\"port\":80}");
    twfRequire(strstr((const char *) f.wire, "\r\nHost: unit.test:80\r\n") != NULL, "HTTPS lost port 80");
    twfRequire(strstr((const char *) f.wire, "\r\nAccept: */*\r\n") != NULL, "missing default HTTP/1 Accept");
    teardown(&f);

    setup(&f,
          "{\"host\":\"unit.test\",\"http-version\":\"both\",\"headers\":{\"Accept\":\"text/plain\"},"
          "\"upgrade-request-headers\":{\"Accept\":\"application/json\"}}");
    const char *accept = strstr((const char *) f.wire, "\r\nAccept:");
    twfRequire(accept != NULL && stringStartsWith(accept, "\r\nAccept: application/json\r\n") &&
                   strstr(accept + 1, "\r\nAccept:") == NULL,
               "upgrade must send only its request-specific Accept");
    teardown(&f);

    setup(&f,
          "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":false,\"scheme\":\"http\",\"port\":443,"
          "\"headers\":{\"aCcEpT\":\"text/plain\","
          "\"x-01\":\"a\",\"x-02\":\"a\",\"x-03\":\"a\",\"x-04\":\"a\",\"x-05\":\"a\","
          "\"x-06\":\"a\",\"x-07\":\"a\",\"x-08\":\"a\",\"x-09\":\"a\",\"x-10\":\"a\","
          "\"x-11\":\"a\",\"x-12\":\"a\",\"x-13\":\"a\",\"x-14\":\"a\",\"x-15\":\"a\",\"x-16\":\"a\"}}");
    checkStartup(&f, false);
    createPeer(&f);
    twfRequire(f.explicit_authority && f.extra_headers == 17, "HTTP/2 lost the port or a configured header");
    teardown(&f);

    setup(&f, "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":false,\"websocket\":true}");
    checkStartup(&f, true);
    twfRequire(f.line == f.carrier, "one-to-one HTTP/2 WebSocket created a separate carrier");
    const httpclient_lstate_t *app = lineGetState(f.line, f.http);
    twfRequire(app->receive.wire == f.line && ! app->pending_up.budget && app->session &&
                   app->line_role == kHttpClientLineDirect,
               "shared HTTP/2 slot did not own its parser, provider and nghttp2 session");
    teardown(&f);
}

static void caseWindowOverrides(void)
{
    twfSetCase("HttpClient window overrides reach the peer");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http2-stream-window\":131072,\"http2-connection-window\":262144}");
    createPeer(&f);
    twfRequire(nghttp2_session_get_remote_settings(f.peer, NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE) == 131072 &&
                   nghttp2_session_get_remote_window_size(f.peer) == 262144,
               "HTTP/2 receive windows differ from configured values");
    teardown(&f);
}

static void caseHttp2WireProfile(void)
{
    twfSetCase("HttpClient H2 Chrome startup and bounded DATA");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    checkStartup(&f, false);
    createPeer(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(nghttp2_session_get_local_settings(ls->session, NGHTTP2_SETTINGS_MAX_FRAME_SIZE) == 16384,
               "receive max frame did not retain protocol default");
    twfRequire(nghttp2_session_get_local_window_size(ls->session) == 15 * 1024 * 1024,
               "local connection window differs from advertised target");
    twfRequire(nghttp2_session_get_stream_local_window_size(ls->session, 1) == 6 * 1024 * 1024,
               "local stream window differs from SETTINGS");
    twfRequire(nghttp2_session_get_remote_settings(f.peer, NGHTTP2_SETTINGS_ENABLE_PUSH) == 0,
               "peer did not receive ENABLE_PUSH=0");
    twfRequire(f.request_streams == 1, "startup did not open exactly one H2 request stream");
    resetWire(&f);
    tunnelUpstreamPayload(f.http, f.line, payload(&f, kLargeBody, false));
    peerPump(&f);
    size_t offset = 0, data_bytes = 0, data_frames = 0;
    while (offset < f.wire_length)
    {
        twfRequire(f.wire_length - offset >= 9, "truncated H2 frame header");
        const uint8_t *frame  = f.wire + offset;
        size_t         length = frameLength(frame);
        twfRequire(length <= f.wire_length - offset - 9, "truncated H2 frame payload");
        if (frame[3] == NGHTTP2_DATA)
        {
            twfRequire(length > 0 && length <= kH2BodyLimit && read32(frame + 5) == 1,
                       "DATA exceeded Chrome payload cap or changed streams");
            twfRequire(! (frame[4] & NGHTTP2_FLAG_END_STREAM), "payload prematurely closed the H2 stream");
            data_bytes += length;
            ++data_frames;
        }
        offset += 9 + length;
    }
    twfRequire(data_bytes == kLargeBody && f.received_body == kLargeBody && data_frames == 5,
               "H2 DATA lost bytes or did not honor its cap");
    twfRequire(f.request_streams == 1 && f.end_streams == 0, "payload changed the one-stream contract");
    tunnelCloseFrom(f.prev, f.line);
    peerConsume(&f);
    twfRequire(f.end_streams == 1, "Finish did not terminate the single H2 stream");
    teardown(&f);
}

static void caseHttp2StartupReentry(bool finish)
{
    twfSetCase(finish ? "HttpClient H2 startup Finish stops HEADERS and releases pending output"
                      : "HttpClient H2 startup nested payload waits for request HEADERS");
    fixture_t f;
    setupWithStartupAction(&f, "{\"host\":\"unit.test\",\"http-version\":2}", finish ? 2 : 1);
    if (finish)
    {
        twfRequire(f.writes == 1 && f.lengths[0] == 70 && f.trace.prev_finish == 1 && f.trace.next_finish == 0,
                   "H2 startup close continued output or reflected Finish");
        twfRequireNoLeakedBuffers();
    }
    else
    {
        checkStartup(&f, false);
        createPeer(&f);
        twfRequire(f.received_body == 20000 && f.request_streams == 1 && f.end_streams == 0,
                   "startup-reentrant H2 payload was lost, reordered, or opened another stream");
    }
    teardown(&f);
}

static void caseHttp2FinishWithActiveAndPending(bool upstream_finish)
{
    twfSetCase(upstream_finish ? "HttpClient H2 nested Finish settles active and pending providers on a live line"
                               : "HttpClient H2 DATA callback Finish settles active and pending providers");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    /* Limit stream credit to one frame. The first handoff reaches the
     * transport after the application callback, with both providers live. */
    createPeerWithWindow(&f, kH2BodyLimit, true);
    resetWire(&f);
    const uint32_t       initial_refs     = twfLineRefCount(f.line);
    const uint32_t       initial_recycles = twfRecycleCount();
    httpclient_lstate_t *ls               = lineGetState(f.carrier, f.http);
    twfRequire(h2DataTryAppend(&ls->h2_data, payload(&f, kLargeBody, false), false),
               "upload provider admission failed");
    f.h2_finish_during_data = true;
    if (upstream_finish)
    {
        twfRequire(h2DataTryAppend(&ls->h2_data, payload(&f, 251, false), false),
                   "pending upload provider admission failed");
        tunnelCloseFrom(f.prev, f.line);
    }
    else
    {
        tunnelUpstreamPayload(f.http, f.line, payload(&f, 251, false));
    }
    twfRequire(! lineIsAlive(f.line), "H2 close retained the application");
    twfRequire(f.writes == 1 && f.trace.next_finish == 0 && f.trace.prev_finish == (upstream_finish ? 0U : 1U),
               "H2 provider output continued or Finish reflected after reentrant close");
    twfRequireLineStateZeroed(f.line, f.http, "H2 reentrant Finish retained provider/session state");
    twfRequireEqualU32(twfLineRefCount(f.line), initial_refs - 1, "H2 reentrant Finish leaked a line reference");
    twfRequireEqualU32(twfRecycleCount() - initial_recycles,
                       3,
                       "H2 reentrant Finish did not settle both payloads and the wire buffer exactly once");
    twfRequireNoLeakedBuffers();
    teardown(&f);
}

static void caseHttp2FlowControlResumes(void)
{
    twfSetCase("HttpClient H2 active provider and pending FIFO resume after WINDOW_UPDATE");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    const uint32_t window = 20000, first_length = 251 * 256, pending_length = 251;
    createPeerWithWindow(&f, window, true);
    resetWire(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    tunnelUpstreamPayload(f.http, f.line, payload(&f, first_length, false));
    twfRequire(ls->h2_data.active != NULL && ls->h2_data.head == NULL && f.writes == 2,
               "stream window did not stop a partially consumed H2 provider");
    twfRequire(nghttp2_session_get_stream_remote_window_size(ls->session, 1) == 0,
               "H2 provider did not exhaust the peer's stream window");
    const size_t blocked_length = f.wire_length;
    tunnelUpstreamPayload(f.http, f.line, payload(&f, pending_length, false));
    twfRequire(f.wire_length == blocked_length && ls->h2_data.active != NULL && ls->h2_data.head != NULL,
               "H2 pending admission emitted bytes despite the exhausted stream window");
    peerConsume(&f);
    twfRequire(f.received_body == window, "H2 sent more or less than the available stream window");
    twfRequire(nghttp2_submit_window_update(
                   f.peer, NGHTTP2_FLAG_NONE, 1, (int32_t) (first_length + pending_length - window + 1U)) == 0,
               "peer could not replenish the blocked H2 stream");
    peerPump(&f);
    twfRequire(f.received_body == first_length + pending_length && f.end_streams == 0,
               "WINDOW_UPDATE failed to resume active and pending H2 payloads in FIFO order");
    twfRequire(ls->h2_data.active == NULL && ls->h2_data.head == NULL && ls->h2_data.tail == NULL,
               "resumed H2 output retained a completed provider");
    twfRequireNoLeakedBuffers();
    tunnelCloseFrom(f.prev, f.line);
    peerConsume(&f);
    twfRequire(f.end_streams == 1, "H2 terminal provider failed after flow-control recovery");
    teardown(&f);
}

static void caseWebSocketStartup(void)
{
    twfSetCase("HttpClient WebSocket keeps conditional extended CONNECT setting");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true}");
    checkStartup(&f, true);
    twfRequire(f.writes == 1, "WebSocket sent CONNECT before peer support was advertised");
    teardown(&f);
}

static void caseH2cSettings(void)
{
    twfSetCase("HttpClient h2c uses the canonical settings payload");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true}");
    httpclient_tstate_t *ts = tunnelGetState(f.http);
    twfRequire(ts->upgrade_settings_payload_len == sizeof(kChromeSettings) &&
                   memoryCompare(ts->upgrade_settings_payload, kChromeSettings, sizeof(kChromeSettings)) == 0,
               "h2c settings drifted from direct H2 settings");
    twfRequire(f.wire_length > 0 && memoryCompare(f.wire, "POST ", 5) == 0,
               "h2c no longer begins with an HTTP/1 request");

    resetWire(&f);
    tunnelDownstreamPayload(
        f.http,
        f.carrier,
        textPayload(&f, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"));
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(ls->session != NULL && ls->runtime_proto == kHttpClientRuntimeHttp2 && ls->h2_stream_id == 3,
               "h2c did not construct a session with the published callback table");
    twfRequire(f.wire_length >= sizeof(kPreface) - 1 && memoryEqual(f.wire, kPreface, sizeof(kPreface) - 1),
               "h2c session did not emit its HTTP/2 preface");
    teardown(&f);
}

static void caseCustomUpgradeSlices(void)
{
    static const char header[] = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: unit\r\n\r\n";
    for (int step = -1; step <= 1; ++step)
    {
        twfSetCase("HttpClient consumes every raw upgrade slice before forwarding later input");
        fixture_t f;
        setup(&f, "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true,\"upgrade-protocol\":\"unit\"}");
        resetWire(&f);
        uint8_t bytes[kHttpReceiveSliceBytes + 8] = {0};
        f.trace.capture                           = bytes;
        f.trace.capture_capacity                  = sizeof(bytes);
        f.prev->fnPayloadD                        = captureRawDown;
        f.raw_down_reentry                        = true;
        sbuf_t      *buf                          = httpTestChargedBuffer((2U << 20) + step * kSbufAllocationAlignment);
        const size_t initial                      = kHttpReceiveSliceBytes;
        sbufSetLength(buf, sizeof(header) - 1 + initial + 1);
        memoryCopy(sbufGetMutablePtr(buf), header, sizeof(header) - 1);
        memorySet(sbufGetMutablePtr(buf) + sizeof(header) - 1, 'A', initial);
        sbufGetMutablePtr(buf)[sizeof(header) - 1 + initial] = 'B';
        tunnelDownstreamPayload(f.http, f.line, buf);
        for (size_t i = 0; i < initial; ++i)
            twfRequire(bytes[i] == 'A', "raw response lost the first slice");
        twfRequireLineStateZeroed(f.line, f.http, "upgrade retained protocol storage");
        twfRequire(tunnelIsTransparentForLine(f.http, f.line) && f.trace.capture_len == initial + 5 &&
                       memoryCompare(bytes + initial, "Btail", 5) == 0 && f.wire_length == 2 &&
                       memoryCompare(f.wire, "EF", 2) == 0,
                   "raw suffix or queued delivery overtook the handoff");
        teardown(&f);
    }
}

static void caseCustomUpgrade(unsigned action)
{
    twfSetCase(action == 3   ? "HttpClient custom upgrade remains active during the opening write"
               : action == 2 ? "HttpClient custom upgrade stops after borrowed-line Finish"
                             : "HttpClient custom upgrade drains the nested FIFO before turning transparent");
    fixture_t f;
    setupWithStartupAction(
        &f,
        "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true,\"upgrade-protocol\":\"unit\"}",
        action == 3 ? 3 : 0);
    uint8_t response[32];
    if (action != 3)
    {
        resetWire(&f);
        f.trace.capture          = response;
        f.trace.capture_capacity = sizeof(response);
        f.prev->fnPayloadD       = captureRawDown;
        f.raw_down_reentry       = action == 0;
        f.raw_up_reentry         = action == 0;
        f.raw_down_finish        = action == 2;
        tunnelHoldPressure(f.prev, f.line, false);
        tunnelHoldPressure(f.prev, f.line, false);
        tunnelHoldPressure(f.next, f.line, true);
        tunnelHoldPressure(f.next, f.line, true);
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "AB"));
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "CD"));
        tunnelDownstreamPayload(
            f.http,
            f.line,
            textPayload(&f, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: unit\r\n"));
        twfRequire(tunnelIsEnabledForLine(f.http, f.line) && f.writes == 0,
                   "custom upgrade turned transparent before the complete response header");
        tunnelDownstreamPayload(f.http, f.line, textPayload(&f, "\r\nserver"));
    }
    if (action == 0 || action == 2)
    {
        if (action == 2)
            twfRequire(lineHasCloseDeadline(f.line) && ! lineCanStartWork(f.line, f.prev),
                       "source Finish did not park behind accepted raw bytes");
        twfRequire(! f.writes && tunnelReceiverPayloadPending(f.http, f.line, true),
                   "raw replay ignored the transport hold");
        tunnelReleaseUpstreamInput(f.next, f.line);
    }
    twfRequireLineStateZeroed(f.line, f.http, "custom upgrade retained state after transition");
    twfRequire(lineIsAlive(f.line) == (action != 2), "custom upgrade changed the owner lifetime");
    if (action == 2)
    {
        twfRequire(! lineCanStartWork(f.line, f.http) && f.writes == 2 && f.wire_length == 4 &&
                       memoryEqual(f.wire, "ABCD", 4) && f.trace.next_finish == 1 && f.trace.prev_finish == 0,
                   "raw Upgrade lost input or reflected Finish on a sealed source");
    }
    else
    {
        twfRequire(tunnelIsTransparentForLine(f.http, f.line) && lineTunnelIsAttached(f.line, f.http),
                   "custom raw upgrade lost transparency or participation");
        if (action == 3)
        {
            twfRequire(f.writes == 2 && f.wire[f.wire_length - 1] == 'Q' && f.trace.prev_payload_bytes == 1,
                       "synchronous custom upgrade lost queued payload");
        }
        else
        {
            twfRequire(f.wire_length == 8 && memoryCompare(f.wire, "ABCDEFGH", 8) == 0 && f.trace.capture_len == 14 &&
                           memoryCompare(response, "servertaillast", 14) == 0,
                       "custom upgrade reordered or lost retained input");
        }
        f.trace.len    = 0;
        f.trace.seq[0] = '\0';
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelHoldPressure(f.prev, f.line, false);
            twfRequire(tunnelConsumerPaused(f.next, f.line, false), "transparent response lost pressure");
            tunnelReleaseDownstreamInput(f.prev, f.line);
            tunnelHoldPressure(f.next, f.line, true);
            twfRequire(tunnelConsumerPaused(f.prev, f.line, true), "transparent upload lost pressure");
            tunnelReleaseUpstreamInput(f.next, f.line);
            twfRequire(! tunnelConsumerPaused(f.prev, f.line, true) && ! tunnelConsumerPaused(f.next, f.line, false),
                       "transparent upgrade retained a stale hold");
            tunnelDownstreamEst(f.http, f.line);
        }
        twfRequire(strcmp(f.trace.seq, "ee") == 0, "transparent custom upgrade lost repeated notifications");
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "Z"));
        twfRequire(f.wire[f.wire_length - 1] == 'Z', "transparent custom upgrade changed later payload");
        tunnelCloseFrom(f.prev, f.line);
        twfRequire(f.trace.next_finish == 1 && f.trace.prev_finish == 0, "transparent custom upgrade lost Finish");
        twfRequireLineStateZeroed(f.line, f.http, "transparent callbacks revived custom upgrade state");
    }
    teardown(&f);
}

static void advanceClock(fixture_t *f, uint64_t time_us)
{
    twfRequire(time_us >= now_us, "fixture moved its clock backwards");
    now_us = time_us;
    twfRequire(wloopProcessEvents(f->env.loop, 0) >= 0, "HttpClient timer dispatch failed");
}

static void finishApplication(fixture_t *f)
{
    tunnelCloseFrom(f->prev, f->line);
    twfRequire(! lineCanStartWork(f->line, f->prev), "the application owner did not retire");
    if (f->carrier != f->line)
    {
        twfRequire(! lineIsAlive(f->line), "stay-alive retained its borrowed application");
        twfRequireLineStateZeroed(f->line, f->http, "detachment retained application state");
    }
    else if (lineIsAlive(f->line))
        twfRequire(tunnelFinishIsDeferred(f->http, f->line) && lineHasCloseDeadline(f->line) &&
                       ! ((httpclient_tstate_t *) tunnelGetState(f->http))->workers[0].owned_lines &&
                       twfComponentTimers(f->env.loop) == 0,
                   "HTTP drain did not share WW's closing entry");
    twfRequire(f->trace.prev_finish == 0, "application Finish reflected toward its sender");
}

static void setupBlockedUploadMode(fixture_t *f, bool stay_alive)
{
    setup(f,
          stay_alive ? "{\"host\":\"unit.test\",\"http-version\":2,\"stay-alive\":true}"
                     : "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeerWithWindow(f, 0, true);
    resetWire(f);
    tunnelUpstreamPayload(f->http, f->line, payload(f, kLargeBody, false));
    httpclient_lstate_t *ls = lineGetState(f->carrier, f->http);
    twfRequire(h2DataPendingBytes(&ls->h2_data) == kLargeBody && f->writes == 0,
               "zero peer window did not retain the complete upload");
    twfRequire(twfComponentTimers(f->env.loop) == 0, "HttpClient armed close timeout before application Finish");
}

static void setupBlockedUpload(fixture_t *f)
{
    setupBlockedUploadMode(f, false);
}

static void requireCarrierClosed(fixture_t *f, unsigned next_finish)
{
    twfRequire(! lineIsAlive(f->carrier), "HttpClient retained its owned carrier after terminal close");
    twfRequire(! lineHasPeerWriteShutdown(f->carrier),
               "HttpClient marked a peer write shutdown on an ordinary carrier");
    twfRequireLineStateZeroed(f->carrier, f->http, "carrier close retained protocol state");
    twfRequireEqualU32(twfLineRefCount(f->carrier), 1, "carrier close leaked a line reference");
    twfRequireEqualU32(f->trace.next_finish, next_finish, "carrier close used the wrong Finish direction/count");
    twfRequire(twfComponentTimers(f->env.loop) == 0, "carrier close retained a drain timer");
    twfRequireNoLeakedBuffers();
}

static void feedWire(fixture_t *f, const uint8_t *bytes, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(f->env.pool, length, 0);
    sbufSetLength(buf, length);
    sbufWrite(buf, bytes, length);
    tunnelDownstreamPayload(f->http, f->carrier, buf);
}

static void peerStartResponse(fixture_t *f, bool end_stream)
{
    nghttp2_nv header = {(uint8_t *) ":status", (uint8_t *) "200", 7, 3, NGHTTP2_NV_FLAG_NONE};
    twfRequire(nghttp2_submit_headers(
                   f->peer, end_stream ? NGHTTP2_FLAG_END_STREAM : NGHTTP2_FLAG_NONE, 1, NULL, &header, 1, NULL) == 0,
               "peer response headers submission failed");
    peerPump(f);
}

static void caseHttp2AlreadyExhaustedWindow(uint32_t body, bool connection)
{
    twfSetCase("HttpClient finishes a fully sent upload with no DATA credit left");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeerWithWindows(&f, connection ? kLargeBody : body, true, ! connection);
    if (body != 0)
        tunnelUpstreamPayload(f.http, f.line, payload(&f, body, false));
    peerConsume(&f);
    twfRequire(f.received_body == body && f.end_streams == 0, "unexpected upload before Finish");
    resetWire(&f);
    finishApplication(&f);
    peerConsume(&f);
    twfRequire(f.request_streams == 1 && f.end_streams == 1 && f.writes == 1 && f.wire[3] == NGHTTP2_HEADERS &&
                   (f.wire[4] & NGHTTP2_FLAG_END_STREAM) != 0,
               "credit-free request termination failed or opened another stream");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp2FinishDrainsAfterApplicationDies(void)
{
    twfSetCase("HttpClient retains a blocked upload on the same line after application Finish");
    fixture_t f;
    setupBlockedUpload(&f);
    finishApplication(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(lineIsAlive(f.carrier) && ls->session != NULL && h2DataPendingBytes(&ls->h2_data) == kLargeBody &&
                   lineHasCloseDeadline(f.line) && f.trace.next_finish == 0,
               "application Finish discarded flow-controlled upload data");

    peerStartResponse(&f, false);
    const uint8_t late_data[] = {0, 0, 1, NGHTTP2_DATA, 0, 0, 0, 0, 1, 'x'};
    feedWire(&f, late_data, sizeof(late_data));
    twfRequire(f.trace.prev_payload == 0 && f.trace.prev_finish == 0 && lineIsAlive(f.carrier),
               "late response DATA reached the closed application or prevented upload draining");
    twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, kLargeBody) == 0,
               "peer could not reopen the upload window");
    peerPump(&f);
    peerConsume(&f);
    twfRequire(f.received_body == kLargeBody && f.end_streams == 1,
               "draining lost accepted bytes or failed to emit exactly one END_STREAM");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp2DrainDeadline(uint32_t timeout_ms, bool complete, bool before_sweep)
{
    twfSetCase("HttpClient wire credit observes the first WW closing deadline");
    fixture_t f;
    setupBlockedUpload(&f);
    GSTATE.line_close_timeout_ms = timeout_ms;
    finishApplication(&f);
    httpclient_lstate_t     *ls       = lineGetState(f.line, f.http);
    const uint64_t           deadline = twfCloseDeadlineMS(f.line);
    const local_idle_item_t *item     = f.line->close_item;
    twfRequire(deadline == now_us / 1000 + timeout_ms && item != NULL && timer_add_calls == 1,
               "application Finish did not arm exactly one WW closing deadline");
    if (complete)
    {
        advanceClock(&f, now_us + UINT64_C(45000000));
        twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, kLargeBody) == 0,
                   "delayed upload credit submission failed");
        peerPump(&f);
        twfRequire(f.end_streams == 1 && f.received_body == kLargeBody,
                   "the default line deadline discarded a legal 45 s upload");
        requireCarrierClosed(&f, 1);
    }
    else
    {
        for (unsigned i = 0; i < 3; ++i)
        {
            advanceClock(&f, now_us + 250000);
            twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, 7) == 0,
                       "partial upload window submission failed");
            peerPump(&f);
            twfRequire(h2DataPendingBytes(&ls->h2_data) == kLargeBody - 7 * (i + 1) &&
                           twfCloseDeadlineMS(f.line) == deadline && f.line->close_item == item &&
                           twfComponentTimers(f.env.loop) == 0,
                       "progress changed the WW deadline");
        }
        if (before_sweep)
        {
            now_us                 = deadline * 1000;
            const uint8_t credit[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 2, 0, 0};
            feedWire(&f, credit, sizeof(credit));
            twfRequire(! lineIsAlive(f.line) && f.writes == 3, "late credit entered before the WW sweep");
        }
        advanceClock(&f, deadline * 1000 + 1000);
        twfRequire(! f.end_streams && f.line->aborting, "timed-out upload emitted END_STREAM");
        requireCarrierClosed(&f, 0);
    }
    teardown(&f);
}

static void caseHttp2DeadlineDuringSynchronousOutput(void)
{
    twfSetCase("HttpClient synchronous final output observes fresh time before the next frame");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeer(&f);
    resetWire(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(h2DataTryAppend(&ls->h2_data, payload(&f, kLargeBody, false), false),
               "final upload provider admission failed");
    f.expire_drain_output = true;
    finishApplication(&f);
    twfRequire(f.wire_length == 9 + kH2BodyLimit && f.writes == 1,
               "final drain emitted another HTTP/2 frame after its fixed deadline");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseHttp2ClosingAdmission(bool refuse)
{
    twfSetCase("HttpClient depends on WW closing registration and cancels on worker drain");
    fixture_t f;
    setupBlockedUpload(&f);
    request_stop_before_timer_add = ! refuse;
    refuse_timer_add              = refuse;
    finishApplication(&f);
    if (! refuse)
    {
        twfRequire(timer_add_calls == 1 && ! f.trace.prev_finish && lineIsAlive(f.line) &&
                       lineHasCloseDeadline(f.line) && wloopQuiesceRequested(f.env.loop) &&
                       ! wloopIsQuiescing(f.env.loop),
                   "a stop request interrupted an admitted close");
        tunnelDispatchQuiesce(getCurrentWorker());
        wloopQuiesceNormalWork(f.env.loop);
        tunnelDispatchDrain(getCurrentWorker());
        f.http->onWorkerStop(f.http, 0, wwLifecycleProcessShutdown());
    }
    twfRequire(f.line->aborting && ! f.end_streams, "failed closing registration sent a stream ending");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void checkRetainedCarrierPing(fixture_t *f)
{
    resetWire(f);
    const uint8_t ping[] = {0, 0, 8, NGHTTP2_PING, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8};
    feedWire(f, ping, sizeof(ping));
    twfRequire(f->wire_length == sizeof(ping) && f->wire[3] == NGHTTP2_PING && f->wire[4] == NGHTTP2_FLAG_ACK &&
                   memoryEqual(f->wire + 9, ping + 9, 8),
               "healthy stay-alive carrier stopped responding");
}

static void caseDetachedUploadDeadline(uint32_t core_ms, bool complete)
{
    twfSetCase("A detached HTTP/2 session keeps the independent upload deadline");
    fixture_t f;
    setupBlockedUploadMode(&f, true);
    GSTATE.line_close_timeout_ms = core_ms;
    const uint64_t start         = now_us / 1000;
    finishApplication(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(f.line != f.carrier && ! lineHasCloseDeadline(f.carrier) && ! ls->application_line &&
                   ls->detached_upload.deadline_ms == start + 30000 && twfComponentTimers(f.env.loop) == 1,
               "application deadline leaked into the retained HTTP/2 carrier");
    advanceClock(&f, (start + 10000) * 1000);
    twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, complete ? kLargeBody : 7) == 0,
               "independent upload credit submission failed");
    peerPump(&f);
    if (complete)
    {
        twfRequire(f.received_body == kLargeBody && f.end_streams == 1 && ! ls->detached_upload.timer &&
                       ! lineHasCloseDeadline(f.carrier) && twfComponentTimers(f.env.loop) == 0,
                   "successful upload retained close work");
        advanceClock(&f, (start + 610000) * 1000);
        checkRetainedCarrierPing(&f);
        tunnelCloseFrom(f.next, f.carrier);
    }
    else
    {
        twfRequire(f.received_body == 7 && ls->detached_upload.deadline_ms == start + 30000,
                   "partial upload did not preserve the independent deadline");
        now_us                 = (start + 30000) * 1000;
        const uint8_t credit[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 2, 0, 0};
        feedWire(&f, credit, sizeof(credit));
        twfRequire(f.writes == 1 && ! f.end_streams && f.carrier->aborting,
                   "late independent credit emitted a frame before timer dispatch");
    }
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseDetachedH2cLateAcceptance(void)
{
    twfSetCase("a late h2c switch cannot send a preface after the detached upload deadline");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade\":true,\"stay-alive\":true}");
    resetWire(&f);
    tunnelNextUpstreamPayload(f.prev, f.line, textPayload(&f, "upload"));
    finishApplication(&f);
    const httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(f.line != f.carrier && ls->detached_upload.timer && ! lineHasCloseDeadline(f.carrier),
               "pending h2c upgrade lost its independent deadline");
    now_us = ls->detached_upload.deadline_ms * 1000;
    tunnelPrevDownstreamPayload(
        f.next,
        f.carrier,
        textPayload(&f, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"));
    twfRequire(f.carrier->aborting && ! f.writes, "expired h2c upgrade emitted output");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseHttp2CarrierFinishDuringDrain(void)
{
    twfSetCase("HttpClient carrier Finish immediately destroys the owned draining line");
    fixture_t f;
    setupBlockedUpload(&f);
    finishApplication(&f);
    tunnelCloseFrom(f.next, f.carrier);
    requireCarrierClosed(&f, 0);
    twfRequire(f.trace.prev_finish == 0, "carrier Finish reflected toward the closed application");
    teardown(&f);
}

static void caseHttp2LinkedUploadDeadline(void)
{
    twfSetCase("a stay-alive carrier receives credit while application Finish waits behind input");
    fixture_t f;
    setupBlockedUploadMode(&f, true);
    tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, kH2DataPauseBytes, false));
    tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, 1, false));
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(lineHasCloseDeadline(f.line) && ! lineHasCloseDeadline(f.carrier) &&
                   lineQueuedPayloadCount(f.line, true) == 1 && ! lineRunnableEventCount(f.line) && ! f.writes,
               "window exhaustion did not keep the application linked");
    const uint8_t credit[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 0, 0, 7};
    now_us                 = twfCloseDeadlineMS(f.line) * 1000 - 1;
    feedWire(&f, credit, sizeof(credit));
    twfRequire(f.writes == 1 && f.wire_length == 9 + 7, "the carrier lost credit before the deadline");
    tunnelHoldPressure(f.next, f.carrier, true);
    feedWire(&f, credit, sizeof(credit));
    wloopEnterOperation();
    tunnelReleaseUpstreamInput(f.next, f.carrier);
    twfRequire(f.writes == 1 && tunnelRetryPending(f.http, f.carrier, true),
               "transport Resume did not schedule the carrier writer");
    ++now_us;
    wloopLeaveOperation(f.env.loop);
    twfRequire(f.writes == 1 && f.line->aborting && f.carrier->aborting && ! lineIsAlive(f.line),
               "the carrier spent credit after its linked application's deadline");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseHttp2CarrierEndsWithParkedUpload(void)
{
    twfSetCase("a departing stay-alive carrier releases its parked application upload");
    fixture_t f;
    setupBlockedUploadMode(&f, true);
    tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, kH2DataPauseBytes, false));
    tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, 1, false));
    twfRequire(tunnelInputGated(f.http, f.line, true) && lineQueuedPayloadCount(f.line, true) == 1,
               "the in-flight suffix did not park on the separate application line");
    tunnelCloseFrom(f.next, f.carrier);
    twfRequire(! lineIsAlive(f.line) && ! f.line->backlog_count && ! lineHasCloseDeadline(f.line) &&
                   f.trace.prev_finish == 1,
               "carrier loss stranded its application input or closed the application twice");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseHttp2PeerReset(bool draining)
{
    twfSetCase(draining ? "HttpClient peer reset cancels a retained upload"
                        : "HttpClient peer reset closes the active application and carrier");
    fixture_t f;
    setupBlockedUpload(&f);
    if (draining)
        finishApplication(&f);
    twfRequire(nghttp2_submit_rst_stream(f.peer, NGHTTP2_FLAG_NONE, 1, NGHTTP2_CANCEL) == 0,
               "peer reset submission failed");
    peerPump(&f);
    requireCarrierClosed(&f, 0);
    twfRequire(! lineIsAlive(f.line) && ! f.trace.prev_finish && f.line->aborting,
               "peer reset reflected Finish or failed to close its active application");
    teardown(&f);
}

static void caseHttp2CompletedResponseReset(bool together)
{
    twfSetCase("HttpClient delivers completed response before NO_ERROR stops the outstanding upload");
    fixture_t f;
    setupBlockedUpload(&f);
    peerStartResponse(&f, false);
    uint8_t received[3];
    f.trace.capture          = received;
    f.trace.capture_capacity = sizeof(received);
    const uint8_t frames[]   = {0,
                                0,
                                3,
                                NGHTTP2_DATA,
                                NGHTTP2_FLAG_END_STREAM,
                                0,
                                0,
                                0,
                                1,
                                'e',
                                'n',
                                'd',
                                0,
                                0,
                                4,
                                NGHTTP2_RST_STREAM,
                                0,
                                0,
                                0,
                                0,
                                1,
                                0,
                                0,
                                0,
                                NGHTTP2_NO_ERROR};
    if (together)
        feedWire(&f, frames, sizeof(frames));
    else
    {
        feedWire(&f, frames, 12);
        twfRequire(lineIsAlive(f.line), "response END_STREAM canceled the request");
        feedWire(&f, frames + 12, sizeof(frames) - 12);
    }
    twfRequire(f.trace.capture_len == 3 && memoryCompare(received, "end", 3) == 0 && f.trace.prev_finish == 1 &&
                   ! lineIsAlive(f.line) && f.writes == 0,
               "completed response lost before reset or upload resumed after reset");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp2ResponseEndDoesNotCancelUpload(bool goaway, bool stay_alive)
{
    twfSetCase(goaway ? "HttpClient graceful GOAWAY after response END_STREAM preserves the accepted upload"
                      : "HttpClient ordinary response END_STREAM does not cancel an unfinished upload");
    fixture_t f;
    setupBlockedUploadMode(&f, stay_alive);
    peerStartResponse(&f, true);
    twfRequire(lineIsAlive(f.carrier) && lineIsAlive(f.line) && f.trace.next_finish == 0 && f.trace.prev_finish == 0,
               "response END_STREAM was mistaken for an unusable HTTP/2 stream");
    finishApplication(&f);
    if (goaway)
    {
        twfRequire(nghttp2_submit_goaway(f.peer, NGHTTP2_FLAG_NONE, 1, NGHTTP2_NO_ERROR, NULL, 0) == 0,
                   "peer GOAWAY submission failed");
        peerPump(&f);
        twfRequire(lineIsAlive(f.carrier) && ! f.carrier->aborting, "graceful GOAWAY canceled the pending upload");
    }
    twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, kLargeBody) == 0,
               "response-ended peer could not reopen the upload window");
    peerPump(&f);
    twfRequire(f.received_body == kLargeBody && f.end_streams == 1, "response-ended stream lost its remaining upload");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp2ShutdownCancelsDrain(bool draining)
{
    twfSetCase(draining ? "HttpClient owner-worker shutdown settles a quiesced upload timer and carrier"
                        : "HttpClient owner-worker shutdown closes an active application and carrier");
    fixture_t f;
    setupBlockedUploadMode(&f, true);
    if (draining)
        finishApplication(&f);
    wloopRequestQuiesce(f.env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(f.env.loop);
    f.http->onWorkerQuiesce(f.http, 0, NULL);
    tunnelDispatchDrain(getCurrentWorker());
    f.http->onWorkerStop(f.http, 0, NULL);
    requireCarrierClosed(&f, 0);
    twfRequire(! f.trace.prev_finish && f.line->aborting == ! draining && ! lineIsAlive(f.line),
               "shutdown reflected Finish toward a detached application or left an active application alive");
    teardown(&f);
}

static void caseHttp2FinishBeforeWebSocketReady(void)
{
    twfSetCase("HttpClient application Finish retains pre-handshake bytes until its fixed deadline");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true}");
    GSTATE.line_close_timeout_ms = 40;
    tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "queued"));
    finishApplication(&f);
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(lineIsAlive(f.carrier) && ! bufferqueueGetEntryCount(&ls->pending_up) &&
                   tunnelInputBytes(f.http, f.line, true) == 6 && lineHasCloseDeadline(f.line),
               "application Finish discarded an upload waiting for WebSocket readiness");
    advanceClock(&f, twfCloseDeadlineMS(f.line) * 1000 + 1001000);
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void setupDetachedHttp2(fixture_t *f)
{
    setup(f, "{\"host\":\"unit.test\",\"http-version\":2,\"stay-alive\":true}");
    createPeer(f);
    finishApplication(f);
    peerConsume(f);
    twfRequire(lineIsAlive(f->carrier) && f->trace.next_finish == 0 && f->end_streams == 1,
               "stay-alive did not retain the carrier after the request END_STREAM");
    httpclient_lstate_t *ls = lineGetState(f->carrier, f->http);
    twfRequire(ls->application_line == NULL && ls->session != NULL && ls->detached_upload.timer == NULL &&
                   ls->detached_upload.deadline_ms == 0 && twfComponentTimers(f->env.loop) == 0,
               "retained HTTP/2 session kept the application or its upload deadline");
}

static void caseHttp2StayAliveShutdown(void)
{
    twfSetCase("HttpClient worker stop releases a detached session after both directions ended");
    fixture_t f;
    setupDetachedHttp2(&f);
    peerStartResponse(&f, true);
    twfRequire(lineIsAlive(f.carrier), "clean response END_STREAM prematurely closed the session");
    wloopRequestQuiesce(f.env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(f.env.loop);
    f.http->onWorkerQuiesce(f.http, 0, NULL);
    tunnelDispatchDrain(getCurrentWorker());
    f.http->onWorkerStop(f.http, 0, NULL);
    requireCarrierClosed(&f, 0);
    twfRequire(f.trace.prev_finish == 0, "worker stop notified a detached application");
    teardown(&f);
}

static void caseHttp2StayAliveReset(uint32_t error_code)
{
    twfSetCase("HttpClient releases the detached session on peer reset after local END_STREAM");
    fixture_t f;
    setupDetachedHttp2(&f);
    peerStartResponse(&f, false);
    twfRequire(nghttp2_submit_rst_stream(f.peer, NGHTTP2_FLAG_NONE, 1, error_code) == 0,
               "peer reset submission failed");
    peerPump(&f);
    requireCarrierClosed(&f, 0);
    twfRequire(f.trace.prev_finish == 0, "peer reset notified a detached application");
    teardown(&f);
}

static void caseDeclinedUpgrade(bool custom, bool detached)
{
    twfSetCase(custom ? "HttpClient rejects a declined custom upgrade without sending chunks"
                      : "HttpClient rejects a declined h2c upgrade without sending chunks");
    fixture_t f;
    setup(&f,
          custom ? "{\"host\":\"unit.test\",\"http-version\":\"both\",\"upgrade-protocol\":\"unit\","
                   "\"headers\":{\"Transfer-Encoding\":\"chunked\"}}"
                 : "{\"host\":\"unit.test\",\"http-version\":\"both\",\"stay-alive\":true,"
                   "\"upgrade-request-headers\":{\"Transfer-Encoding\":\"chunked\",\"Content-Length\":\"5\"}}");
    twfRequire(f.wire_length > 0 && f.wire_length < sizeof(f.wire), "missing opening header");
    f.wire[f.wire_length] = '\0';
    twfRequire(strstr((const char *) f.wire, "Content-Length:") == NULL &&
                   strstr((const char *) f.wire, "Transfer-Encoding:") == NULL,
               "a configured header gave the upgrade request a body");
    resetWire(&f);
    tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "hello"));
    if (detached)
        finishApplication(&f);
    tunnelDownstreamPayload(f.http, f.carrier, textPayload(&f, "HTTP/1.1 103 Early Hints\r\n\r\n"));
    twfRequire(lineIsAlive(f.carrier) && f.writes == 0, "an interim response settled the upgrade");
    tunnelDownstreamPayload(f.http, f.carrier, textPayload(&f, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nerr"));
    twfRequire(f.writes == 0 && f.trace.prev_payload == 0, "declined upgrade leaked request or response bytes");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == (custom ? 1U : 0U),
               "declined upgrade left the application open or reflected Finish");
    requireCarrierClosed(&f, custom ? 1U : 0U);
    teardown(&f);
}

static void enableWebSocketConnect(fixture_t *f)
{
    createPeer(f);
    const nghttp2_settings_entry connect = {NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1};
    twfRequire(nghttp2_submit_settings(f->peer, NGHTTP2_FLAG_NONE, &connect, 1) == 0,
               "peer could not enable extended CONNECT");
    peerPump(f);
    twfRequire(f->request_streams == 1, "extended CONNECT was not sent");
}

static void setupWebSocketConnect(fixture_t *f)
{
    setup(f,
          "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"websocket-extensions\":\"permessage-"
          "deflate\"}");
    enableWebSocketConnect(f);
    resetWire(f);
    tunnelUpstreamPayload(f->http, f->line, textPayload(f, "queued"));
    twfRequire(f->writes == 0, "WebSocket data preceded the CONNECT response");
}

static size_t webSocketUpgradeResponse(fixture_t *f, uint8_t *response, size_t capacity, const char *protocol)
{
    const httpclient_lstate_t *ls = lineGetState(f->carrier, f->http);
    char                       accept[128];
    httpBuildWebSocketAccept(ls->websocket_key, accept, sizeof(accept));
    int n = snprintf((char *) response,
                     capacity,
                     "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                     "Sec-WebSocket-Accept: %s%s%s\r\n\r\n",
                     accept,
                     protocol ? "\r\nSec-WebSocket-Protocol: " : "",
                     protocol ? protocol : "");
    twfRequire(n > 0 && (size_t) n < capacity, "WebSocket response overflow");
    return (size_t) n;
}

static void caseWebSocketNegotiation(bool http2, bool interim, size_t length, bool mismatch)
{
    twfSetCase(http2 ? "HttpClient validates the final extended CONNECT response"
                     : "HttpClient validates the final WebSocket Upgrade response");
    char protocol[129];
    twfRequire(length > 0 && length < sizeof(protocol), "invalid subprotocol length");
    memorySet(protocol, 'a', length);
    protocol[length] = '\0';
    char json[256];
    int  n = snprintf(json,
                     sizeof(json),
                     "{\"host\":\"unit.test\",\"http-version\":%d,\"websocket\":true,\"websocket-subprotocol\":\"%s\"}",
                     http2 ? 2 : 1,
                     protocol);
    twfRequire(n > 0 && (size_t) n < sizeof(json), "fixture JSON overflow");
    fixture_t f;
    setup(&f, json);
    if (http2)
        enableWebSocketConnect(&f);
    resetWire(&f);
    tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "Q"));
    if (interim)
    {
        if (http2)
        {
            nghttp2_nv hints[] = {
                {(uint8_t *) ":status", (uint8_t *) "103", 7, 3, NGHTTP2_NV_FLAG_NONE},
                {(uint8_t *) "sec-websocket-extensions", (uint8_t *) "hint", 24, 4, NGHTTP2_NV_FLAG_NONE},
            };
            twfRequire(nghttp2_submit_headers(f.peer, NGHTTP2_FLAG_NONE, 1, NULL, hints, ARRAY_SIZE(hints), NULL) == 0,
                       "peer could not submit interim response");
            peerPump(&f);
        }
        else
            tunnelDownstreamPayload(
                f.http,
                f.carrier,
                textPayload(&f, "HTTP/1.1 103 Early Hints\r\nSec-WebSocket-Extensions: hint\r\n\r\n"));
        twfRequire(lineIsAlive(f.carrier) && f.writes == 0, "interim response settled the WebSocket handshake");
    }
    if (mismatch)
        protocol[length - 1] = 'A';
    if (http2)
    {
        nghttp2_nv headers[] = {
            {(uint8_t *) ":status", (uint8_t *) "200", 7, 3, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) "sec-websocket-protocol", (uint8_t *) protocol, 22, length, NGHTTP2_NV_FLAG_NONE},
        };
        twfRequire(nghttp2_submit_headers(f.peer, NGHTTP2_FLAG_NONE, 1, NULL, headers, ARRAY_SIZE(headers), NULL) == 0,
                   "peer could not submit final response");
        const uint8_t *data  = NULL;
        nghttp2_ssize  bytes = nghttp2_session_mem_send2(f.peer, &data);
        twfRequire(bytes > 0, "peer did not serialize its response");
        feedWire(&f, data, (uint32_t) bytes);
    }
    else
    {
        uint8_t response[512];
        size_t  bytes = webSocketUpgradeResponse(&f, response, sizeof(response), protocol);
        feedWire(&f, response, (uint32_t) bytes);
    }
    if (mismatch)
    {
        twfRequire(! lineIsAlive(f.line) && f.writes == 0, "mismatched protocol released application bytes");
        requireCarrierClosed(&f, http2 ? 0 : 1);
    }
    else
    {
        size_t         offset = http2 ? HTTP2_FRAME_HDLEN : 0;
        const uint8_t *frame  = f.wire + offset;
        twfRequire(lineIsAlive(f.line) && f.writes == 1 && f.wire_length == offset + 7 && frame[0] == 0x82 &&
                       frame[1] == 0x81 && (frame[6] ^ frame[2]) == 'Q',
                   "final handshake did not release exactly the accepted upload");
    }
    teardown(&f);
}

static input_result_t writeDuringWebSocketHandshake(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, line, buf);
    tunnelNextUpstreamPayload(prev, line, textPayload(active, "nested"));
    return kInputReady;
}

/* End the last binary message exactly at the slice boundary so the
 * remaining four bytes always start a new frame in the same delivery. */
static size_t webSocketOpeningSlice(fixture_t *f, uint8_t *response, size_t capacity, bool http2, unsigned messages)
{
    size_t off;
    if (http2)
    {
        const uint8_t success[] = {0, 0, 1, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, 0, 0, 0, 1, 0x88};
        memoryCopy(response, success, sizeof(success));
        const http2_frame_hd header = {
            .length = capacity - sizeof(success) - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
        http2FrameHdPack(&header, response + sizeof(success));
        off = sizeof(success) + HTTP2_FRAME_HDLEN;
    }
    else
        off = webSocketUpgradeResponse(f, response, capacity, NULL);
    if (messages == 0)
        return off;
    for (unsigned i = 1; i < messages; ++i)
    {
        response[off++] = 0x82;
        response[off++] = 1;
        response[off++] = 'x';
    }
    const size_t bytes = kHttpReceiveSliceBytes - off - 4;
    response[off]      = 0x82;
    response[off + 1]  = 126;
    response[off + 2]  = (uint8_t) (bytes >> 8);
    response[off + 3]  = (uint8_t) bytes;
    return kHttpReceiveSliceBytes;
}

static void caseWebSocketCloseDuringHandshake(bool http2, bool split_slice)
{
    twfSetCase("HttpClient consumes a coalesced WebSocket Close before replaying the upload");
    fixture_t f;
    if (http2)
        setupWebSocketConnect(&f);
    else
    {
        setupPending(&f, 2);
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "queued"));
    }
    if (split_slice)
        f.prev->fnPayloadD = writeDuringWebSocketHandshake;
    uint8_t       response[kHttpReceiveSliceBytes + 4] = {0};
    const size_t  off     = webSocketOpeningSlice(&f, response, sizeof(response), http2, split_slice ? 1 : 0);
    const uint8_t close[] = {0x88, 2, 0x03, 0xe8};
    memoryCopy(response + off, close, sizeof(close));
    feedWire(&f, response, (uint32_t) (off + sizeof(close)));
    const size_t start = http2 ? HTTP2_FRAME_HDLEN : 0;
    twfRequire(f.writes == 1 && f.wire_length == start + 8 && f.wire[start] == 0x88 &&
                   f.trace.prev_payload == (split_slice ? 1U : 0U),
               "data preceded the coalesced Close reply");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == 1, "coalesced Close did not retire the application");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp1WebSocketOpeningEnd(unsigned messages, bool peer_close, bool eof)
{
    twfSetCase(! eof        ? "HTTP/1 WebSocket Close at the opening receive limit"
               : peer_close ? "HTTP/1 WebSocket Close and wire EOF at the opening receive limit"
                            : "HTTP/1 WebSocket wire EOF at the opening receive limit");
    fixture_t f;
    setupPending(&f, 2);
    uint8_t response[512], captured[65];
    f.prev->fnFinishD        = twfPrevFinish;
    f.trace.capture          = captured;
    f.trace.capture_capacity = sizeof(captured);
    if (! eof)
        tunnelNextUpstreamPayload(f.prev, f.line, textPayload(&f, "queued"));

    /* Keep 101, every one-byte message and Close in a single wire slice.
     * Only the body count can force the decoder to yield here. */
    size_t off = webSocketUpgradeResponse(&f, response, sizeof(response), NULL);
    for (unsigned i = 0; i < messages; ++i)
    {
        response[off++] = 0x82;
        response[off++] = 1;
        response[off++] = (uint8_t) (i + 1);
    }
    if (peer_close)
    {
        const uint8_t close[] = {0x88, 2, 0x03, 0xe8};
        memoryCopy(response + off, close, sizeof(close));
        off += sizeof(close);
    }

    wloopEnterOperation();
    feedWire(&f, response, (uint32_t) off);
    twfRequireEqualU32(f.trace.prev_payload, 64, "unexpected opening receive boundary");
    if (eof)
    {
        tunnelCloseFrom(f.next, f.carrier);
        if (messages > 64)
            twfRequire(tunnelFinishIsDeferred(f.http, f.carrier), "wire EOF overtook the held message");
    }
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);

    twfRequire(f.trace.prev_payload == messages && f.trace.capture_len == messages, "lost or duplicated a message");
    for (unsigned i = 0; i < messages; ++i)
        twfRequire(captured[i] == i + 1, "opening messages arrived out of order");
    const char *finish = strchr(f.trace.seq, 'f');
    twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && f.trace.prev_finish == 1 && finish &&
                   ! strchr(finish, 'p'),
               "opening did not end with one orderly application Finish");
    if (eof)
        twfRequire(! f.writes, "WebSocket output reached the departed wire");
    else
        twfRequire(f.writes == 1 && f.wire_length == 8 && f.wire[0] == 0x88 && f.wire[1] == 0x82 &&
                       (f.wire[6] ^ f.wire[2]) == 3 && (f.wire[7] ^ f.wire[3]) == 0xe8,
                   "expected only a masked WebSocket Close echoing status 1000");
    requireCarrierClosed(&f, ! eof);
    teardown(&f);
}

static void caseWebSocketUploadDuringOpening(bool carrier)
{
    twfSetCase(carrier ? "A retained carrier holds uploads during a yielded CONNECT response"
                       : "A direct client holds uploads during a yielded CONNECT response");
    fixture_t f;
    setup(&f,
          carrier ? "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"stay-alive\":true}"
                  : "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true}");
    enableWebSocketConnect(&f);
    resetWire(&f);
    /* Empty messages spend the decoder's event allowance without queuing
     * a delivery on the application. One body remains in the same read. */
    enum
    {
        kEmptyMessages = kTunnelPayloadHandoffBytes / kHttpReceiveSliceBytes
    };
    uint8_t response[10 + HTTP2_FRAME_HDLEN + 2 * kEmptyMessages + 3];
    size_t  off = webSocketOpeningSlice(&f, response, sizeof(response), true, 0);
    for (unsigned i = 0; i < kEmptyMessages; ++i)
    {
        response[off++] = 0x82;
        response[off++] = 0;
    }
    response[off++] = 0x82;
    response[off++] = 1;
    response[off++] = 'x';

    wloopEnterOperation();
    feedWire(&f, response, (uint32_t) off);
    const httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(ls->websocket_active && ls->receive.held && ! f.trace.prev_payload, "CONNECT did not yield");
    tunnelNextUpstreamPayload(f.prev, f.line, textPayload(&f, "Q"));
    twfRequire(! f.writes && ! h2DataPendingBytes(&ls->h2_data) &&
                   (carrier ? bufferqueueGetLength(&ls->pending_up) : tunnelInputBytes(f.http, f.line, true)) == 1,
               "upload entered the DATA provider before the opening receive completed");
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(f.trace.prev_payload == 1 && f.writes == 1 && f.wire_length == HTTP2_FRAME_HDLEN + 7 &&
                   f.wire[3] == NGHTTP2_DATA && f.wire[9] == 0x82 && (f.wire[11] ^ f.wire[15]) == 'Q',
               "resumed CONNECT did not release its upload exactly once");
    teardown(&f);
}

static void caseWebSocketFinishDuringOpening(unsigned messages, bool peer_close)
{
    twfSetCase(peer_close ? "Application Finish during CONNECT preserves the peer Close status"
                          : "Application Finish during CONNECT drains the upload before Close");
    fixture_t f;
    setupWebSocketConnect(&f);
    f.prev->fnPayloadD = captureRawDown;
    f.raw_down_finish  = true;

    uint8_t       response[kHttpReceiveSliceBytes + 4] = {0};
    const size_t  off    = webSocketOpeningSlice(&f, response, sizeof(response), true, messages);
    const uint8_t last[] = {peer_close ? 0x88 : 0x82, 2, 0x03, 0xe8};
    memoryCopy(response + off, last, sizeof(last));
    feedWire(&f, response, sizeof(response));
    httpTestSettle(f.env.loop);
    twfRequire(! f.raw_down_finish && f.trace.prev_payload == 1 && ! lineIsAlive(f.line) && ! f.trace.prev_finish,
               "first body failed to finish the application or received a reflected Finish");

    const uint8_t *data = f.wire;
    if (! peer_close)
    {
        const uint8_t *frame = data + HTTP2_FRAME_HDLEN;
        twfRequire(f.wire_length >= HTTP2_FRAME_HDLEN + 12 && frameLength(data) == 12 && data[3] == NGHTTP2_DATA &&
                       data[4] == 0 && read32(data + 5) == 1 && frame[0] == 0x82 && frame[1] == 0x86,
                   "queued upload missing before WebSocket Close");
        for (size_t i = 0; i < 6; ++i)
            twfRequire((frame[6 + i] ^ frame[2 + i % 4]) == "queued"[i], "queued upload changed during Finish");
        data = frame + 12;
    }
    const size_t   length = peer_close ? 8 : 6;
    const uint8_t *close  = data + HTTP2_FRAME_HDLEN;
    twfRequire(data + HTTP2_FRAME_HDLEN + length == f.wire + f.wire_length && frameLength(data) == length &&
                   data[3] == NGHTTP2_DATA && data[4] == NGHTTP2_FLAG_END_STREAM && read32(data + 5) == 1 &&
                   close[0] == 0x88 && close[1] == (peer_close ? 0x82 : 0x80),
               "expected exactly one masked Close with END_STREAM");
    if (peer_close)
        twfRequire((close[6] ^ close[2]) == 3 && (close[7] ^ close[3]) == 0xe8, "lost peer Close status 1000");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseWebSocketUploadReplayRefused(void)
{
    twfSetCase("HttpClient aborts a deferred upload when HTTP/2 refuses a queued WebSocket frame");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"http2-data-limit\":2097152}");
    enableWebSocketConnect(&f);
    resetWire(&f);
    /* With its 14-byte mask and header the frame exactly fits the
     * provider's byte limit. The actual allocation cannot fit its
     * independent charge limit, even with no spare body capacity. */
    tunnelUpstreamPayload(f.http, f.line, payload(&f, (2U << 20) - 14, false));
    twfRequire(lineInputCost(f.line, true).charge > (2U << 20), "startup payload missed provider charge boundary");
    tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "tail"));
    finishApplication(&f);
    twfRequire(lineIsAlive(f.carrier) && ! f.writes, "Finish did not wait for CONNECT");
    peerStartResponse(&f, false);
    twfRequire(! f.writes, "failed replay sent a later upload or a normal Close");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseWebSocketUploadCompaction(void)
{
    twfSetCase("HttpClient compacts a small WebSocket upload on oversized storage before CONNECT");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"http2-data-limit\":2097152}");
    enableWebSocketConnect(&f);
    resetWire(&f);
    tunnelUpstreamPayload(f.http, f.line, chargedPayload(32U << 20, "x"));
    twfRequire(! f.writes && tunnelInputBytes(f.http, f.line, true) == 1 && lineInputCost(f.line, true).charge < 1024,
               "CONNECT did not hold one compacted byte in WW");
    const uint8_t accepted[] = {0, 0, 1, NGHTTP2_HEADERS, NGHTTP2_FLAG_END_HEADERS, 0, 0, 0, 1, 0x88};
    feedWire(&f, accepted, sizeof(accepted));
    twfRequire(f.wire_length == 16 && f.wire[3] == NGHTTP2_DATA && f.wire[9] == 0x82 && f.wire[10] == 0x81 &&
                   (f.wire[11] ^ f.wire[15]) == 'x' && ! lineInputCost(f.line, true).charge,
               "CONNECT changed or repeated the compacted WebSocket upload");
    teardown(&f);
}

static void caseWebSocketExtensionsRejected(void)
{
    twfSetCase("HttpClient rejects negotiated HTTP/2 WebSocket extensions before releasing queued data");
    fixture_t f;
    setupWebSocketConnect(&f);
    nghttp2_nv headers[] = {
        {(uint8_t *) ":status", (uint8_t *) "200", 7, 3, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) "sec-websocket-extensions", (uint8_t *) "permessage-deflate", 24, 18, NGHTTP2_NV_FLAG_NONE},
    };
    twfRequire(nghttp2_submit_headers(f.peer, NGHTTP2_FLAG_NONE, 1, NULL, headers, ARRAY_SIZE(headers), NULL) == 0,
               "peer could not submit extension response");
    peerPump(&f);
    twfRequire(f.writes == 0 && ! lineIsAlive(f.line) && ! f.trace.prev_finish && f.line->aborting,
               "unsupported extension activated the WebSocket");
    requireCarrierClosed(&f, 0);
    teardown(&f);
}

static void caseWebSocketCloseDuringConnect(bool finish, bool detached)
{
    twfSetCase(detached ? "HttpClient honors WebSocket Close before replaying a detached upload"
                        : "HttpClient receives CONNECT success and WebSocket Close in the same delivery");
    fixture_t f;
    setupWebSocketConnect(&f);
    if (detached)
        finishApplication(&f);
    /* Indexed :status 200 followed by an unmasked Close carrying status 1000. */
    const uint8_t response[] = {
        0,
        0,
        1,
        NGHTTP2_HEADERS,
        NGHTTP2_FLAG_END_HEADERS,
        0,
        0,
        0,
        1,
        0x88,
        0,
        0,
        4,
        NGHTTP2_DATA,
        0,
        0,
        0,
        0,
        1,
        0x88,
        2,
        0x03,
        0xe8,
    };
    f.finish_first   = finish;
    f.nested_payload = ! finish && ! detached;
    feedWire(&f, response, sizeof(response));
    twfRequire(f.writes == 1 && f.wire_length == 17 && f.wire[3] == NGHTTP2_DATA && frameLength(f.wire) == 8 &&
                   (f.wire[4] & NGHTTP2_FLAG_END_STREAM) != 0,
               "WebSocket Close was split or followed by queued application data");
    const uint8_t *close = f.wire + 9;
    twfRequire(close[0] == 0x88 && close[1] == 0x82 && (close[6] ^ close[2]) == 3 && (close[7] ^ close[3]) == 0xe8,
               "WebSocket Close did not echo the masked peer status");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == (detached ? 0U : 1U),
               "WebSocket Close missed the application or reflected Finish");
    requireCarrierClosed(&f, finish ? 0U : 1U);
    teardown(&f);
}

static void caseWebSocketCloseCredit(bool peer_close, uint8_t credit, bool expire)
{
    twfSetCase("HttpClient finishes a masked Close with exact credit or expires under the original deadline");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true}");
    GSTATE.line_close_timeout_ms = 1000;
    enableWebSocketConnect(&f);
    const nghttp2_settings_entry limit = {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, credit};
    twfRequire(nghttp2_submit_settings(f.peer, NGHTTP2_FLAG_NONE, &limit, 1) == 0, "peer window change failed");
    peerPump(&f);
    peerStartResponse(&f, false);
    resetWire(&f);
    if (peer_close)
    {
        tunnelHoldPressure(f.prev, f.line, false);
        const uint8_t close[] = {0, 0, 2, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, 0x88, 0};
        feedWire(&f, close, sizeof(close));
    }
    else
        finishApplication(&f);
    twfRequire(! lineCanStartWork(f.line, f.prev) && f.trace.prev_finish == (peer_close ? 1U : 0U),
               "Close retained the application or reflected Finish");
    if (credit < 6)
    {
        const httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
        twfRequire(lineIsAlive(f.carrier) && ls->application_line == NULL &&
                       ! tunnelConsumerPaused(f.next, f.carrier, false) && lineHasCloseDeadline(f.line) &&
                       timer_add_calls == 1 && h2DataPendingBytes(&ls->h2_data) == 6U - credit &&
                       f.writes == (credit != 0) &&
                       (credit == 0 || (frameLength(f.wire) == credit && ! (f.wire[4] & NGHTTP2_FLAG_END_STREAM))),
                   "partial Close lost its carrier or finalized prematurely");
        if (expire)
            advanceClock(&f, twfCloseDeadlineMS(f.line) * 1000 + 1001000);
        else
        {
            const uint8_t update[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 0, 0, (uint8_t) (6 - credit)};
            feedWire(&f, update, sizeof(update));
        }
    }
    if (! expire)
    {
        const size_t last = credit == 1 ? 10 : 0;
        twfRequire(f.wire_length == 9 * f.writes + 6 && f.wire[9] == 0x88 && f.wire[credit == 1 ? 19 : 10] == 0x80 &&
                       f.wire[last + 3] == NGHTTP2_DATA && (f.wire[last + 4] & NGHTTP2_FLAG_END_STREAM) != 0,
                   "Close did not terminate precisely on its final byte");
    }
    requireCarrierClosed(&f, expire ? 0U : 1U);
    teardown(&f);
}

static void caseRetainedWebSocketClose(bool local_first, uint8_t peer_flags)
{
    twfSetCase(local_first ? "A retained WebSocket reads peer Close after local END_STREAM"
                           : "Peer Close ends a retained WebSocket after its reply");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"stay-alive\":true}");
    enableWebSocketConnect(&f);
    peerStartResponse(&f, false);
    resetWire(&f);
    if (local_first)
    {
        finishApplication(&f);
        httpTestSettle(f.env.loop);
        twfRequire(lineIsAlive(f.carrier) && ! f.trace.next_finish && f.writes == 1 &&
                       f.wire[4] == NGHTTP2_FLAG_END_STREAM,
                   "expected the wire to survive local END_STREAM");

        /* Discard the late message and Ping. The peer can still end the
         * WebSocket on this stream after the application has left. */
        const uint8_t late[] = {0, 0, 5, NGHTTP2_DATA, 0, 0, 0, 0, 1, 0x82, 1, 'x', 0x89, 0};
        feedWire(&f, late, sizeof(late));
        httpTestSettle(f.env.loop);
        twfRequire(lineIsAlive(f.carrier) && ! f.trace.prev_payload && f.writes == 1,
                   "late WebSocket input closed the carrier or generated DATA after END_STREAM");
    }

    const uint8_t close[] = {0, 0, 2, NGHTTP2_DATA, peer_flags, 0, 0, 0, 1, 0x88, 0};
    feedWire(&f, close, sizeof(close));
    httpTestSettle(f.env.loop);
    twfRequire(f.writes == 1 && f.wire_length == HTTP2_FRAME_HDLEN + 6 && f.wire[3] == NGHTTP2_DATA &&
                   f.wire[4] == NGHTTP2_FLAG_END_STREAM && f.wire[9] == 0x88 && f.wire[10] == 0x80,
               "expected exactly one masked Close with END_STREAM");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == (local_first ? 0U : 1U),
               "peer Close missed the application or reflected Finish");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseWebSocketPingAfterClose(void)
{
    twfSetCase("a yielded WebSocket Ping cannot queue DATA behind a retained carrier's Close");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"websocket\":true,\"stay-alive\":true}");
    enableWebSocketConnect(&f);
    const nghttp2_settings_entry limit = {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 6};
    twfRequire(nghttp2_submit_settings(f.peer, NGHTTP2_FLAG_NONE, &limit, 1) == 0, "peer window change failed");
    peerPump(&f);
    peerStartResponse(&f, false);
    resetWire(&f);
    const uint8_t ping[] = {0, 0, 2, NGHTTP2_DATA, 0, 0, 0, 0, 1, 0x89, 0};
    feedWire(&f, ping, sizeof(ping));
    twfRequire(f.wire_length == HTTP2_FRAME_HDLEN + 6 && f.wire[9] == 0x8a && f.wire[10] == 0x80,
               "the live stream did not spend its initial credit on a masked Pong");
    resetWire(&f);
    tunnelHoldDownstreamInput(f.prev, f.line);

    // The last body and a Ping share a receive slice. Closing the reader
    // releases the body and lets the decoder reach the Ping after Close.
    enum
    {
        kBodies = kTunnelPayloadHandoffBytes / kHttpReceiveSliceBytes + 1
    };
    uint8_t              input[HTTP2_FRAME_HDLEN + 3 * (kBodies + 1)] = {0};
    const http2_frame_hd header = {.length = sizeof(input) - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
    http2FrameHdPack(&header, input);
    for (unsigned i = 0; i <= kBodies; ++i)
    {
        uint8_t *frame = input + HTTP2_FRAME_HDLEN + 3 * i;
        frame[0]       = i == kBodies ? 0x89 : 0x82;
        frame[1]       = 1;
        frame[2]       = 'x';
    }
    feedWire(&f, input, sizeof(input));
    httpTestSettle(f.env.loop);
    const httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    twfRequire(ls->receive.held && ! f.trace.prev_payload && ! f.writes, "expected the body to hold the Ping");
    finishApplication(&f);
    httpTestSettle(f.env.loop);
    const uint8_t update[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 0, 0, 6};
    feedWire(&f, update, sizeof(update));
    httpTestSettle(f.env.loop);
    twfRequire(lineIsAlive(f.carrier) && ! f.trace.prev_payload && f.wire_length == HTTP2_FRAME_HDLEN + 6 &&
                   f.wire[3] == NGHTTP2_DATA && f.wire[4] == NGHTTP2_FLAG_END_STREAM && f.wire[9] == 0x88 &&
                   ! closeDrainIsActive(&ls->detached_upload) && ! h2DataPendingBytes(&ls->h2_data) &&
                   ! h2DataRetainedCharge(&ls->h2_data),
               "a Pong remained behind the terminal DATA frame");
    checkRetainedCarrierPing(&f);
    teardown(&f);
}

static void caseWebSocketReentrantWrites(void)
{
    twfSetCase("HttpClient serializes a WebSocket payload without headroom and ignores input during Close");
    fixture_t f;
    setupPending(&f, 2);
    acceptWebSocket(&f);
    sbuf_t *buf             = twfTrackAcquired(sbufCreate(1));
    sbufSetLength(buf, 1);
    sbufWrite(buf, "A", 1);
    f.nested_payload = true;
    tunnelUpstreamPayload(f.http, f.line, buf);
    twfRequire(f.writes == 2 && f.lengths[0] == 7 && f.lengths[1] == 13 && f.wire[0] == 0x82 &&
                   (f.wire[6] ^ f.wire[2]) == 'A',
               "nested output split a WebSocket data frame");

    resetWire(&f);
    f.nested_payload      = true;
    const uint8_t close[] = {0x88, 0};
    feedWire(&f, close, sizeof(close));
    twfRequire(f.writes == 1 && f.wire_length == 6 && f.wire[0] == 0x88 && f.wire[1] == 0x80,
               "nested application bytes followed a WebSocket Close");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == 1 && f.trace.next_finish == 1,
               "WebSocket Close did not settle both sides");
    teardown(&f);
}

static void caseHttp2StayAliveInvalidPing(void)
{
    twfSetCase("HttpClient releases a detached HTTP/2 session on connection error");
    fixture_t f;
    setupDetachedHttp2(&f);
    /* PING must have exactly eight payload bytes. nghttp2 reports the error through GOAWAY. */
    const uint8_t bad_ping[] = {0, 0, 0, NGHTTP2_PING, 0, 0, 0, 0, 0};
    feedWire(&f, bad_ping, sizeof(bad_ping));
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseHttp2StayAlivePeerGoAway(uint32_t error_code)
{
    twfSetCase("HttpClient keeps an accepted stream on graceful GOAWAY and closes on connection error");
    fixture_t f;
    setupDetachedHttp2(&f);
    twfRequire(nghttp2_submit_goaway(f.peer, NGHTTP2_FLAG_NONE, 1, error_code, NULL, 0) == 0,
               "peer GOAWAY submission failed");
    peerPump(&f);
    if (error_code == NGHTTP2_NO_ERROR)
    {
        twfRequire(lineIsAlive(f.carrier), "graceful GOAWAY dropped a response on an accepted stream");
        peerStartResponse(&f, true);
    }
    requireCarrierClosed(&f, error_code == NGHTTP2_NO_ERROR ? 1 : 0);
    teardown(&f);
}

static input_result_t discardPressureWire(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(line == active->carrier, "HTTP/2 output used the application line");
    lineReuseBuffer(line, buf);
    if (active->pause_on_next_output)
    {
        active->pause_on_next_output = false;
        /* Pause on the first DATA write after credit. Keep older inputs
         * queued to ensure pressure is visible before a worker yield. */
        for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamPayload(next, line, bufferpoolGetSmallBuffer(active->env.pool));
        tunnelHoldPressure(next, line, true);
    }
    return kInputReady;
}

static void caseCarrierPressureChangesBeforeWake(void)
{
    twfSetCase("a carrier resamples pressure before a queued notification runs");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2,\"stay-alive\":true}");
    createPeerWithWindow(&f, 0, true);
    httpclient_lstate_t *wire = lineGetState(f.carrier, f.http);

    /* Finishing a control read can make a pending application hold
     * relevant before the reader's own decision runs. */
    wloopEnterOperation();
    httpReceiveControl(&wire->receive, f.http, f.carrier, false, true);
    tunnelHoldPressure(f.prev, f.line, false);
    httpclientUpdateRead(wire);
    twfRequire(tunnelConsumerPaused(f.next, f.carrier, false), "carrier did not restore application pressure");
    tunnelReleaseDownstreamInput(f.prev, f.line);
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(! tunnelConsumerPaused(f.next, f.carrier, false), "application left its carrier paused after release");

    /* A writer pass can sample a held transport before WW gets to the
     * independent carrier decision. Release it in the same worker turn. */
    wloopEnterOperation();
    tunnelHoldPressure(f.next, f.carrier, true);
    twfRequire(httpclientRefreshSource(wire) && tunnelConsumerPaused(f.prev, f.line, true),
               "carrier did not apply the sampled hold to its application");
    tunnelReleaseUpstreamInput(f.next, f.carrier);
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(! tunnelConsumerPaused(f.prev, f.line, true), "carrier left its application paused after release");

    teardown(&f);
}

static void caseHttp2PressureCombinesTransportPause(bool during_write)
{
    twfSetCase("HttpClient upload high/low pressure combines with the next transport's Pause");
    fixture_t f;
    setup(&f, "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeerWithWindow(&f, 0, true);
    f.trace.len          = 0;
    f.trace.seq[0]       = '\0';
    const uint32_t bytes = 1024 * 1024 + 1;
    tunnelUpstreamPayload(f.http, f.line, payload(&f, bytes, false));
    twfRequire(tunnelConsumerPaused(f.prev, f.line, true),
               "upload above high water did not Pause its application once");
    if (during_write)
        f.pause_on_next_output = true;
    else
    {
        tunnelHoldPressure(f.next, f.carrier, true);
        twfRequire(tunnelConsumerPaused(f.prev, f.line, true), "transport Pause repeated an existing hold");
    }
    f.next->fnPayloadU      = discardPressureWire;
    const uint32_t credit   = bytes - 128 * 1024;
    const uint8_t  update[] = {0,
                               0,
                               4,
                               NGHTTP2_WINDOW_UPDATE,
                               0,
                               0,
                               0,
                               0,
                               1,
                               (uint8_t) (credit >> 24),
                               (uint8_t) (credit >> 16),
                               (uint8_t) (credit >> 8),
                               (uint8_t) credit};
    feedWire(&f, update, sizeof(update));
    if (during_write)
    {
        twfRequire(! f.pause_on_next_output && lineRunnableEventCount(f.carrier) != 0,
                   "transport pressure test failed to force a yield");
        twfRequire(tunnelConsumerPaused(f.prev, f.line, true), "application resumed despite transport pressure");
        httpTestSettle(f.env.loop);
    }
    httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
    const size_t         sent = during_write ? kH2BodyLimit : 0;
    twfRequire(h2DataPendingBytes(&ls->h2_data) == bytes - sent && ls->h2_output.waiting,
               "credit bypassed transport Pause or delayed feedback");
    twfRequire(tunnelConsumerPaused(f.prev, f.line, true),
               "low water resumed the application while its transport remained paused");
    tunnelReleaseUpstreamInput(f.next, f.carrier);
    twfRequire(h2DataPendingBytes(&ls->h2_data) == 128 * 1024, "transport Resume did not spend the available credit");
    twfRequire(! tunnelConsumerPaused(f.prev, f.line, true), "clearing both pressure reasons did not Resume once");
    teardown(&f);
}

static void caseHttp2QueueHardLimit(bool charge, bool custom_limit)
{
    twfSetCase(charge ? "HttpClient HTTP/2 upload rejects excess retained allocation charge"
                      : "HttpClient HTTP/2 upload rejects an over-limit body");
    fixture_t f;
    setup(&f,
          custom_limit ? "{\"host\":\"unit.test\",\"http-version\":2,\"http2-data-limit\":2097152}"
                       : "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeerWithWindow(&f, 0, true);
    const uint32_t limit = (custom_limit ? 2U : 16U) * 1024 * 1024;
    if (charge)
    {
        tunnelUpstreamPayload(f.http, f.line, chargedPayload(limit, "x"));
        httpclient_lstate_t *ls = lineGetState(f.carrier, f.http);
        twfRequire(lineIsAlive(f.carrier) && h2DataRetainedCharge(&ls->h2_data) == limit &&
                       h2DataPendingBytes(&ls->h2_data) == 1,
                   "HTTP/2 provider rejected its inclusive allocation-charge limit");
        tunnelUpstreamPayload(f.http, f.line, textPayload(&f, "x"));
    }
    else
        tunnelUpstreamPayload(f.http, f.line, payload(&f, limit + 1, false));
    requireCarrierClosed(&f, 0);
    twfRequire(! lineIsAlive(f.line) && ! f.trace.prev_finish && f.line->aborting,
               "HTTP/2 provider limit did not settle the affected application");
    teardown(&f);
}

static void finishApplicationAfterQueuedReset(tunnel_t *prev, line_t *line)
{
    fixture_t *f = active;
    /* The carrier reset runs first, requesting retirement on the
     * application behind its already submitted source Finish. */
    const uint8_t reset[] = {0, 0, 4, NGHTTP2_RST_STREAM, 0, 0, 0, 0, 1, 0, 0, 0, NGHTTP2_CANCEL};
    feedWire(f, reset, sizeof(reset));
    tunnelCloseFrom(prev, line);
    twfRequire(! lineCanStartWork(line, prev) && lineIsAlive(f->carrier),
               "queued carrier loss entered a different active line");
}

static void caseHttp2CarrierCloseAllowsIndependentApplicationFinish(void)
{
    twfSetCase("HttpClient queued carrier close competes with an earlier application Finish");
    fixture_t f;
    setupBlockedUploadMode(&f, true);
    f.prev->fnEstD = finishApplicationAfterQueuedReset;
    tunnelDownstreamEst(f.prev, f.line);
    requireCarrierClosed(&f, 0);
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == 0 && f.writes == 0,
               "carrier close reflected to the finished application or admitted more output");
    teardown(&f);
}

static void finishCarrierOnReadResume(tunnel_t *next, line_t *carrier)
{
    fixture_t *f = active;
    twfRequire(carrier == f->carrier && carrier != f->line, "Resume reached the wrong transport");
    twfRequire(! tunnelCanSend(f->http, f->line, false) && ! lineCanStartWork(f->line, f->prev),
               "wire Resume preceded the application close");
    tunnelCloseFrom(next, carrier);
    twfRequire(! lineCanStartWork(carrier, next), "transport remained admitted after close");
}

static void caseHttp2FinishReleasesApplicationReadPause(bool carrier_finishes)
{
    twfSetCase("HttpClient application Finish releases response-read Pause for upload control frames");
    fixture_t f;
    setup(&f,
          carrier_finishes ? "{\"host\":\"unit.test\",\"http-version\":2,\"stay-alive\":true}"
                           : "{\"host\":\"unit.test\",\"http-version\":2}");
    createPeerWithWindow(&f, 0, true);
    resetWire(&f);
    f.trace.len    = 0;
    f.trace.seq[0] = '\0';
    tunnelHoldPressure(f.prev, f.line, false);
    twfRequire(tunnelConsumerPaused(f.next, f.carrier, false), "application read Pause did not reach its wire");
    if (! carrier_finishes)
    {
        tunnelNextUpstreamPayload(f.prev, f.line, payload(&f, kLargeBody, false));
        twfRequire(! tunnelConsumerPaused(f.next, f.carrier, false),
                   "waiting for credit did not reopen the control reader");
    }
    finishApplication(&f);
    twfRequire(! tunnelConsumerPaused(f.next, f.carrier, false),
               "application Finish did not release the carrier read hold");
    if (carrier_finishes)
    {
        finishCarrierOnReadResume(f.next, f.carrier);
        requireCarrierClosed(&f, 0);
        teardown(&f);
        return;
    }
    twfRequire(nghttp2_submit_window_update(f.peer, NGHTTP2_FLAG_NONE, 1, kLargeBody + 1) == 0,
               "resumed carrier could not receive upload credit");
    peerPump(&f);
    twfRequire(f.received_body == kLargeBody && f.end_streams == 1 && f.trace.prev_finish == 0,
               "released carrier read hold did not complete the upload without application callbacks");
    requireCarrierClosed(&f, 1);
    teardown(&f);
}

static void caseSplitRequestPaths(void)
{
    twfSetCase("HttpClient substitutes both split paths and appends the token to each query");
    fixture_t f;
    setupFixture(&f,
                 "{\"host\":\"unit.test\",\"http-version\":1,\"http1-mode\":\"split\","
                 "\"headers\":{\"accept\":\"text/plain\"},"
                 "\"split\":{\"id-placement\":\"path\",\"direction-placement\":\"path\","
                 "\"download-headers\":{\"Accept\":\"application/octet-stream\"},"
                 "\"upload-path\":\"/ww/{direction}/{id}.bin?part=1\",\"download-path\":\"/ww/{id}/{direction}.bin\","
                 "\"token\":\"test\",\"token-placement\":\"query\",\"token-name\":\"tk\",\"cache-bypass\":false}}");
    // Both owned halves are settled through their normal deferred close.
    f.next->fnInitU = twfNextInit;
    f.carrier       = f.line;
    tunnelNextUpstreamInit(f.prev, f.line);
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "split startup did not run");
    twfRequire(lineIsAlive(f.line) && f.wire_length < sizeof(f.wire), "split startup failed");
    f.wire[f.wire_length]         = '\0';
    const httpclient_lstate_t *ls = lineGetState(f.line, f.http);
    char                       upload[128], download[128];
    snprintf(upload, sizeof(upload), "POST /ww/upload/%s.bin?part=1&tk=test HTTP/1.1\r\n", ls->split_id);
    snprintf(download, sizeof(download), "GET /ww/%s/download.bin?tk=test HTTP/1.1\r\n", ls->split_id);
    const char *upload_request   = (const char *) f.wire;
    const char *download_request = strstr(upload_request, download);
    twfRequire(stringStartsWith(upload_request, upload) && download_request != NULL,
               "split request targets lost a substitution, literal suffix or query token");
    char accept[64];
    twfRequire(httpFindHeaderValue(upload_request, "Accept", accept, sizeof(accept)) &&
                   strcmp(accept, "text/plain") == 0,
               "upload lost the common Accept");
    twfRequire(httpFindHeaderValue(download_request, "Accept", accept, sizeof(accept)) &&
                   strcmp(accept, "application/octet-stream") == 0,
               "download lost its request-specific Accept");

    tunnelCloseFrom(f.prev, f.line);
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0 && f.trace.next_finish == 2,
               "split close did not retire both transports");
    teardown(&f);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "fixture random initialization failed");
    frandInit();
    caseFinishDuringUpload(false);
    caseFinishDuringUpload(true);
    caseFinishDuringCompleteHeader();
    caseFinishDuringWebSocketReplay(false);
    caseFinishDuringWebSocketReplay(true);
    caseOwnedTransportInitAfterWorkerStop(false);
    caseOwnedTransportInitAfterWorkerStop(true);
    caseSplitRequestPaths();
    const uint32_t sizes[] = {0, 5, kH1BodyLimit, kH1BodyLimit + 1, kLargeBody};
    for (size_t i = 0; i < ARRAY_SIZE(sizes); ++i)
    {
        caseHttp1Chunks(sizes[i], false);
        caseHttp1Chunks(sizes[i], true);
    }
    caseHttp1PayloadFromInit();
    caseHttp1NestedPayload();
    caseHttp1FinishDuringBody();
    for (unsigned mode = 0; mode < 5; ++mode)
    {
        casePendingLimits(mode, false);
        casePendingLimits(mode, true);
    }
    casePendingWebSocketReplay(false);
    casePendingWebSocketReplay(true);
    casePendingManyBuffers();
    caseConfiguredHeaders();
    caseWindowOverrides();
    caseHttp2WireProfile();
    caseHttp2StartupReentry(false);
    caseHttp2StartupReentry(true);
    caseHttp2FinishWithActiveAndPending(false);
    caseHttp2FinishWithActiveAndPending(true);
    caseHttp2FlowControlResumes();
    caseHttp2AlreadyExhaustedWindow(0, false);
    caseHttp2AlreadyExhaustedWindow(20, false);
    caseHttp2AlreadyExhaustedWindow(65535, true);
    caseHttp2FinishDrainsAfterApplicationDies();
    caseHttp2DrainDeadline(60000, true, false);
    caseHttp2DrainDeadline(600000, true, false);
    caseHttp2DrainDeadline(60000, false, false);
    caseHttp2DrainDeadline(600000, false, false);
    caseHttp2DrainDeadline(30000, false, true);
    caseHttp2DeadlineDuringSynchronousOutput();
    caseHttp2ClosingAdmission(false);
    caseHttp2ClosingAdmission(true);
    caseDetachedH2cLateAcceptance();
    caseDetachedUploadDeadline(5000, false);
    caseDetachedUploadDeadline(5000, true);
    caseDetachedUploadDeadline(600000, false);
    caseDetachedUploadDeadline(600000, true);
    caseHttp2CarrierFinishDuringDrain();
    caseHttp2CarrierEndsWithParkedUpload();
    caseHttp2LinkedUploadDeadline();
    caseHttp2PeerReset(false);
    caseHttp2PeerReset(true);
    caseHttp2CompletedResponseReset(false);
    caseHttp2CompletedResponseReset(true);
    caseHttp2ResponseEndDoesNotCancelUpload(false, false);
    caseHttp2ResponseEndDoesNotCancelUpload(true, false);
    caseHttp2ResponseEndDoesNotCancelUpload(true, true);
    caseHttp2ShutdownCancelsDrain(false);
    caseHttp2ShutdownCancelsDrain(true);
    caseHttp2FinishBeforeWebSocketReady();
    caseHttp2StayAliveShutdown();
    caseHttp2StayAliveReset(NGHTTP2_CANCEL);
    caseHttp2StayAliveReset(NGHTTP2_NO_ERROR);
    caseHttp2StayAliveInvalidPing();
    caseHttp2StayAlivePeerGoAway(NGHTTP2_NO_ERROR);
    caseHttp2StayAlivePeerGoAway(NGHTTP2_INTERNAL_ERROR);
    caseDeclinedUpgrade(false, false);
    caseDeclinedUpgrade(false, true);
    caseDeclinedUpgrade(true, false);
    caseCarrierPressureChangesBeforeWake();
    caseHttp2PressureCombinesTransportPause(false);
    caseHttp2PressureCombinesTransportPause(true);
    caseHttp2QueueHardLimit(false, false);
    caseHttp2QueueHardLimit(true, false);
    caseHttp2QueueHardLimit(true, true);
    caseHttp2CarrierCloseAllowsIndependentApplicationFinish();
    caseHttp2FinishReleasesApplicationReadPause(false);
    caseHttp2FinishReleasesApplicationReadPause(true);
    caseWebSocketStartup();
    for (unsigned http2 = 0; http2 < 2; ++http2)
    {
        caseWebSocketNegotiation(http2 != 0, true, 3, false);
        caseWebSocketNegotiation(http2 != 0, false, 127, false);
        caseWebSocketNegotiation(http2 != 0, false, 128, false);
        caseWebSocketNegotiation(http2 != 0, false, 128, true);
        caseWebSocketCloseDuringHandshake(http2 != 0, true);
    }
    caseWebSocketCloseDuringHandshake(false, false);
    for (unsigned messages = 64; messages <= 65; ++messages)
    {
        caseHttp1WebSocketOpeningEnd(messages, true, false);
        caseHttp1WebSocketOpeningEnd(messages, false, true);
        caseHttp1WebSocketOpeningEnd(messages, true, true);
    }
    for (unsigned messages = kTunnelDispatchQuantum - 1; messages <= kTunnelDispatchQuantum + 1; ++messages)
    {
        caseWebSocketFinishDuringOpening(messages, false);
        caseWebSocketFinishDuringOpening(messages, true);
    }
    caseWebSocketUploadDuringOpening(false);
    caseWebSocketUploadDuringOpening(true);
    caseWebSocketUploadReplayRefused();
    caseWebSocketUploadCompaction();
    caseWebSocketExtensionsRejected();
    caseWebSocketCloseDuringConnect(false, false);
    caseWebSocketCloseDuringConnect(true, false);
    caseWebSocketCloseDuringConnect(false, true);
    caseWebSocketCloseCredit(true, 0, false);
    caseWebSocketCloseCredit(true, 1, false);
    caseWebSocketCloseCredit(true, 6, false);
    caseWebSocketCloseCredit(true, 1, true);
    caseWebSocketCloseCredit(false, 6, false);
    caseRetainedWebSocketClose(false, NGHTTP2_FLAG_END_STREAM);
    caseRetainedWebSocketClose(true, NGHTTP2_FLAG_END_STREAM);
    caseRetainedWebSocketClose(true, NGHTTP2_FLAG_NONE);
    caseWebSocketPingAfterClose();
    caseWebSocketReentrantWrites();
    caseH2cSettings();
    caseCustomUpgrade(0);
    caseCustomUpgrade(2);
    caseCustomUpgrade(3);
    caseCustomUpgradeSlices();
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
