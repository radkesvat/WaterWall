/*
 * Covers: httpserver chunked terminator; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes,
 * caseBodylessRequestStaysOpenForResponse, caseHeaderLimitExcludesDeliveredBody,
 * caseCustomUpgradeKeepsIndependentLifetimes, caseChunkedSuffixTailroom,
 * HTTP/1 and HTTP/2 method mismatch diagnostics and complete path matching with and without WebSocket.
 * CTest: waterwall.httpserver_chunked_terminator_unit
 */
/*
 * A terminating HTTP/1.1 chunk can arrive separately from the empty trailer
 * line. The parser must resume trailer scanning without spinning, and body end
 * in single mode must leave the Waterwall line open.
 */
#include "HttpServer/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "loggers/network_logger.h"

enum
{
    kTestLargeBufferSize = 4096
};

static char     method_log[1024];
static unsigned method_log_count;

static void captureMethodLog(int level, const char *text, int length)
{
    if (level != LOG_LEVEL_WARN || text == NULL || length <= 0 || strstr(text, "method mismatch") == NULL)
        return;
    const size_t copied = min((size_t) length, sizeof(method_log) - 1);
    memoryCopy(method_log, text, copied);
    method_log[copied] = '\0';
    ++method_log_count;
}

typedef struct httpserver_chunked_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *http;
    tunnel_t        *next;
    line_t          *line;
    line_t          *service;
    tunnel_chain_t  *chain;
    bool             retired;
} httpserver_chunked_fixture_t;

static void fixtureSetupOwnedWire(httpserver_chunked_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpserver_tstate_t), sizeof(httpserver_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->http != NULL, "failed to create the HttpServer tunnel");
    ((httpserver_tstate_t *) tunnelGetState(fixture->http))->version_mode = kHttpVersionModeHttp1;

    fixture->http->fnInitU    = httpserverTunnelUpstreamInit;
    fixture->http->fnPayloadU = httpserverTunnelUpstreamPayload;
    fixture->http->fnPayloadD = httpserverTunnelDownstreamPayload;
    fixture->http->fnFinishU  = httpserverTunnelUpstreamFinish;
    fixture->http->fnFinishD  = httpserverTunnelDownstreamFinish;
    fixture->http->fnPauseU   = httpserverTunnelUpstreamPause;
    fixture->http->fnResumeU  = httpserverTunnelUpstreamResume;
    fixture->http->fnPauseD   = httpserverTunnelDownstreamPause;
    fixture->http->fnResumeD  = httpserverTunnelDownstreamResume;

    tunnelBind(fixture->prev, fixture->http);
    tunnelBind(fixture->http, fixture->next);

    fixture->chain   = httpTestChain(fixture->http);
    fixture->line    = httpTestLine(fixture->prev);
    fixture->retired = true;
}

static void fixtureStartWaiting(httpserver_chunked_fixture_t *fixture)
{
    fixtureSetupOwnedWire(fixture);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    memoryZero(&fixture->trace, sizeof(fixture->trace));
    fixture->retired        = false;
}

static void fixtureSetup(httpserver_chunked_fixture_t *fixture)
{
    fixtureStartWaiting(fixture);
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    ls->runtime_proto     = kHttpServerRuntimeHttp1;
    ls->h1_headers_parsed = true;
    ls->h1_body_mode      = kHttpServerH1BodyChunked;
    tunnelUnblockDownstreamPayload(fixture->http, fixture->line);
}

static void fixtureFeed(httpserver_chunked_fixture_t *fixture, const char *bytes)
{
    const uint32_t len = (uint32_t) strlen(bytes);
    sbuf_t        *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(buf, len);
    sbufWrite(buf, bytes, len);
    tunnelUpstreamPayload(fixture->http, fixture->line, buf);
}

static void fixtureTeardown(httpserver_chunked_fixture_t *fixture)
{
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    if (fixture->retired)
    {
        twfRequireLineStateZeroed(fixture->line, fixture->http, "HttpServer retained retired state");
    }
    else
    {
        twfRequire(ls->tunnel == fixture->http, "HttpServer destroyed its state at HTTP body end");
        tunnelCloseFrom(fixture->prev, fixture->line, NULL);
    }
    if (fixture->service)
    {
        httpserverSplitWorkerStop(fixture->http, 0, wwLifecycleStartupRollback());
        twfReleaseObservedLine(fixture->service);
        httpserverSplitDestroyWorkers(tunnelGetState(fixture->http));
    }
    twfReleaseObservedLine(fixture->line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes(void)
{
    twfSetCase("HttpServer chunked terminator split across payloads");

    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);

    fixtureFeed(&fixture, "5\r\nhello\r\n");
    fixtureFeed(&fixture, "0\r\n");

    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(! ls->h1_request_finished, "HttpServer completed a partial trailer block");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "HttpServer did not forward exactly one body chunk");
    twfRequireEqualU32(fixture.trace.next_payload_bytes, 5, "HttpServer forwarded the wrong body length");

    fixtureFeed(&fixture, "\r\n");

    twfRequire(ls->h1_request_finished, "HttpServer did not complete the chunked request");
    twfRequire(lineIsAlive(fixture.line), "HttpServer closed a single-mode line at request body end");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "HttpServer reflected request body end into Finish");
    twfRequire(bufferstreamGetLength(&ls->in_stream) == 0, "HttpServer retained chunk trailer bytes");

    fixtureFeed(&fixture, "x");

    twfRequire(bufferstreamGetLength(&ls->in_stream) == 0, "HttpServer buffered bytes after request completion");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "HttpServer forwarded trailing request bytes");

    fixtureTeardown(&fixture);
}

static void caseDeclinedBodylessUpgrade(void)
{
    twfSetCase("HttpServer closes a declined upgrade before waiting for a body");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    ls->h1_headers_parsed   = false;
    fixtureFeed(&fixture,
                "POST / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
    twfRequire(fixture.trace.prev_finish == 1 && fixture.trace.next_finish == 1 && fixture.trace.next_payload == 0,
               "declined bodyless upgrade left the peer or backend waiting");
    fixture.retired = true;
    fixtureTeardown(&fixture);
}

static void caseBodylessRequestStaysOpenForResponse(void)
{
    twfSetCase("HttpServer bodyless request remains open for response");

    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);

    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    httpserverLinestateDestroy(ls);
    httpserverLinestateInitialize(ls, fixture.http, fixture.line);
    ls->runtime_proto = kHttpServerRuntimeHttp1;

    httpserver_tstate_t *ts = tunnelGetState(fixture.http);
    ts->status_code         = 200;

    fixtureFeed(&fixture, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");

    twfRequire(ls->h1_request_finished, "HttpServer did not record the bodyless request end");
    twfRequire(lineIsAlive(fixture.line), "HttpServer closed a bodyless single-mode request");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "HttpServer reflected a bodyless request into Finish");

    sbuf_t *response = bufferpoolGetLargeBuffer(fixture.env.pool);
    sbufSetLength(response, 2);
    sbufWrite(response, "ok", 2);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, response);

    twfRequire(fixture.trace.prev_payload > 0, "HttpServer did not emit a response for a bodyless request");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HttpServer closed while emitting the response");

    fixtureTeardown(&fixture);
}

static void caseHeaderLimitExcludesDeliveredBody(unsigned mode)
{
    twfSetCase("HttpServer checks header size separately from a large delivered body");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    httpserver_lstate_t *ls      = lineGetState(fixture.line, fixture.http);
    ls->h1_headers_parsed        = false;
    const char    *header        = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2097152\r\n\r\n";
    const uint32_t header_length = (uint32_t) stringLength(header);
    const uint32_t length        = LARGE_BUFFER_SIZE_RAM_HIGH;
    sbuf_t        *input         = bufferpoolTryGetBestFit(fixture.env.pool, length, 0);
    memorySet(sbufGetMutablePtr(input), 'b', length);
    sbufSetLength(input, length);
    if (mode == 0)
        memoryCopy(sbufGetMutablePtr(input), header, header_length);
    else if (mode == 1)
        memoryCopy((uint8_t *) sbufGetMutablePtr(input) + kHttp1MaxHeaderBytes, "\r\n\r\n", 4);
    bufferstreamPush(&ls->in_stream, input);
    bool accepted = httpserverTransportHandleHttp1RequestHeaderPhase(fixture.http, fixture.line, ls);
    twfRequire(accepted == (mode == 0), "HTTP header admission used the complete delivery length");
    if (accepted)
    {
        twfRequire(ls->h1_headers_parsed, "valid coalesced HTTP headers were not parsed");
        twfRequire(bufferstreamGetLength(&ls->in_stream) == length - header_length,
                   "header parsing lost or consumed the following body");
        twfRequire(bufferstreamViewByteAt(&ls->in_stream, length - header_length - 1) == 'b',
                   "header parsing changed the trailing body");
    }
    fixtureTeardown(&fixture);
}

static bool fixtureAcceptsRequest(httpserver_chunked_fixture_t *fixture, bool http2, const char *method,
                                  const char *path)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    if (http2)
    {
        twfRequire(nghttp2_session_callbacks_new(&ts->cbs) == 0, "server callbacks allocation failed");
        ts->h2_limits = (h2_limits_t) {kH2DataDefaultLimit, 1048576, 1048576};
        httpserverTransportInitializeHttp2Callbacks(ts->cbs);
        twfRequire(httpserverTransportPrepareHttp2Session(fixture->http, fixture->line, ls),
                   "HTTP/2 session preparation failed");
        nghttp2_session_callbacks *callbacks = NULL;
        nghttp2_session           *peer      = NULL;
        twfRequire(nghttp2_session_callbacks_new(&callbacks) == 0, "peer callbacks allocation failed");
        twfRequire(nghttp2_session_client_new(&peer, callbacks, NULL) == 0, "peer session allocation failed");
        nghttp2_session_callbacks_del(callbacks);
        twfRequire(nghttp2_submit_settings(peer, NGHTTP2_FLAG_NONE, NULL, 0) == 0, "peer SETTINGS failed");
        nghttp2_nv headers[] = {
            {(uint8_t *) ":method", (uint8_t *) method, 7, strlen(method), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":path", (uint8_t *) path, 5, strlen(path), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":authority", (uint8_t *) "unit.test", 10, 9, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":protocol", (uint8_t *) "websocket", 9, 9, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) "sec-websocket-version", (uint8_t *) "13", 21, 2, NGHTTP2_NV_FLAG_NONE},
        };
        const size_t count = ts->websocket_enabled ? ARRAY_SIZE(headers) : 4;
        twfRequire(nghttp2_submit_request2(peer, NULL, headers, count, NULL, NULL) == 1,
                   "peer request submission failed");
        for (;;)
        {
            const uint8_t *wire   = NULL;
            nghttp2_ssize  length = nghttp2_session_mem_send2(peer, &wire);
            twfRequire(length >= 0, "peer request serialization failed");
            if (length == 0)
                break;
            twfRequire(nghttp2_session_mem_recv2(ls->session, wire, (size_t) length) == length,
                       "server could not process the HTTP/2 request");
        }
        twfRequire(ls->h2_stream_id == 1, "HTTP/2 request did not reach HttpServer");
        nghttp2_session_del(peer);
        nghttp2_session_callbacks_del(ts->cbs);
        ts->cbs = NULL;
        return ts->websocket_enabled ? ls->websocket_active : ! ls->h2_request_rejected;
    }

    char        request[kTestLargeBufferSize];
    const char *extra = ts->websocket_enabled ? "Connection: Upgrade\r\nUpgrade: websocket\r\n"
                                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                                "Sec-WebSocket-Version: 13\r\n"
                                              : "";
    int length = snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: unit.test\r\n%s\r\n", method, path, extra);
    twfRequire(length > 0 && (size_t) length < sizeof(request), "HTTP/1 fixture request overflow");
    ls->h1_headers_parsed = false;
    sbuf_t *input         = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(input, (size_t) length);
    sbufWrite(input, request, (size_t) length);
    bufferstreamPush(&ls->in_stream, input);
    return httpserverTransportHandleHttp1RequestHeaderPhase(fixture->http, fixture->line, ls);
}

static void casePathMatching(bool http2, bool websocket, size_t length, bool match)
{
    twfSetCase(http2 ? "HttpServer checks the complete HTTP/2 path" : "HttpServer checks the complete HTTP/1 path");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    char path[2049];
    twfRequire(length > 0 && length < sizeof(path), "invalid fixture target length");
    memorySet(path, 'x', length);
    path[0]                 = '/';
    path[length]            = '\0';
    httpserver_tstate_t *ts = tunnelGetState(fixture.http);
    ts->expected_path       = stringDuplicate(path);
    ts->websocket_enabled   = websocket;
    if (! match)
        path[length - 1] = 'y';
    const char *method = websocket && http2 ? "CONNECT" : "GET";
    twfRequire(fixtureAcceptsRequest(&fixture, http2, method, path) == match, "long path comparison failed");
    memoryFree(ts->expected_path);
    fixtureTeardown(&fixture);
}

static void caseMethodMismatchDiagnostics(bool http2, const char *method, const char *expected_label)
{
    twfSetCase(http2 ? "HttpServer HTTP/2 method rejection diagnostics"
                     : "HttpServer HTTP/1 method rejection diagnostics");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    httpserver_tstate_t *ts                = tunnelGetState(fixture.http);
    char                 expected_method[] = "GET";
    ts->expected_method                    = expected_method;
    method_log_count                       = 0;
    method_log[0]                          = '\0';
    twfRequire(! fixtureAcceptsRequest(&fixture, http2, method, "/"), "method mismatch was accepted");

    char expected[96];
    snprintf(expected, sizeof(expected), "expected=GET got=%s", expected_label);
    twfRequire(method_log_count == 1 && strstr(method_log, expected) != NULL,
               "method rejection omitted the safe expected/received protocol names");
    snprintf(expected, sizeof(expected), "got_bytes=%zu", strlen(method));
    twfRequire(strstr(method_log, expected) != NULL, "method rejection omitted the observed token length");
    if (strcmp(expected_label, "<unknown>") == 0)
        twfRequire(strstr(method_log, method) == NULL, "method rejection exposed an unknown peer token");
    twfRequire(lineIsAlive(fixture.line), "method validation destroyed the borrowed line");
    fixtureTeardown(&fixture);
}

static httpserver_chunked_fixture_t *upgrade_fixture;
static char                          upgrade_up[16], upgrade_down[256];
static size_t                        upgrade_up_len, upgrade_down_len;
static bool                          upgrade_injected;
static unsigned                      upgrade_stop;

static sbuf_t *upgradeBuffer(line_t *line, const char *text)
{
    sbuf_t        *buf    = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    const uint32_t length = (uint32_t) strlen(text);
    sbufSetLength(buf, length);
    sbufWrite(buf, text, length);
    return buf;
}

static void upgradeRequestSink(tunnel_t *next, line_t *line, sbuf_t *buf)
{
    twfRequire(upgrade_up_len + sbufGetLength(buf) < sizeof(upgrade_up), "raw request capture overflow");
    memoryCopy(upgrade_up + upgrade_up_len, sbufGetRawPtr(buf), sbufGetLength(buf));
    upgrade_up_len += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
    if (upgrade_up_len == 1)
    {
        if (upgrade_stop == 1)
        {
            tunnelCloseFrom(next, line, NULL);
            return;
        }
        fixtureFeed(upgrade_fixture, "C");
    }
}

static void upgradeResponseSink(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    const bool initial     = ! upgrade_injected;
    const bool queued_body = sbufGetLength(buf) == 1 && *(const char *) sbufGetRawPtr(buf) == 'Q';
    twfRequire(upgrade_down_len + sbufGetLength(buf) < sizeof(upgrade_down), "raw response capture overflow");
    memoryCopy(upgrade_down + upgrade_down_len, sbufGetRawPtr(buf), sbufGetLength(buf));
    upgrade_down_len += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
    if (initial)
    {
        upgrade_injected = true;
        twfRequire(tunnelIsEnabledForLine(prev->next, line),
                   "HttpServer turned transparent before the 101 handoff settled");
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelUpstreamPause(prev->next, line);
            tunnelDownstreamPause(prev->next, upgrade_fixture->service);
        }
        if (upgrade_stop >= 2)
        {
            /* These reverse/cross-line callbacks are queued. Exercise the
             * per-direction charge ceiling in one retained delivery. */
            sbuf_t *nested = httpTestChargedBuffer(kHttpServerUpgradeQueueChargeLimit + kSbufAllocationAlignment);
            sbufSetLength(nested, 1);
            sbufWrite(nested, "x", 1);
            if (upgrade_stop == 2)
                tunnelUpstreamPayload(prev->next, line, nested);
            else
                tunnelDownstreamPayload(prev->next, upgrade_fixture->service, nested);
            return;
        }
        fixtureFeed(upgrade_fixture, "B");
        tunnelDownstreamPayload(prev->next, upgrade_fixture->service, upgradeBuffer(line, "R"));
    }
    else if (queued_body && upgrade_stop == 0)
    {
        fixtureFeed(upgrade_fixture, "D");
    }
}

static void upgradeDuringNextInit(tunnel_t *next, line_t *line)
{
    twfRequire(line != upgrade_fixture->line, "raw-capable Init reused the borrowed wire");
    upgrade_fixture->service = line;
    lineRef(line);
    twfNextInit(next, line);
    tunnelDownstreamPayload(next->prev, line, upgradeBuffer(line, "Q"));
    fixtureFeed(upgrade_fixture,
                "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: raw-test\r\n\r\nA");
    if (upgrade_stop == 0)
        twfRequire(lineIsAlive(line) && tunnelIsEnabledForLine(next->prev, line),
                   "raw transition retired its required service mapping");
    if (upgrade_stop == 1)
        twfRequire(lineIsAlive(line) && upgrade_up_len == 0, "queued raw input entered the active service Init");
}

static void drainUpgradeSiblingClose(httpserver_chunked_fixture_t *fixture)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    for (unsigned attempt = 0; attempt < 8 && ! list_empty(&ts->split_workers[0].pending_close); ++attempt)
        twfRequire(wloopProcessEvents(fixture->env.loop, 5) >= 0, "raw sibling continuation dispatch failed");
    twfRequire(list_empty(&ts->split_workers[0].pending_close), "raw sibling close did not settle");
}

static void caseCustomUpgradeKeepsIndependentLifetimes(unsigned stop)
{
    twfSetCase("HttpServer custom upgrade preserves independent service and wire with nested tails");
    httpserver_chunked_fixture_t fixture;
    fixtureSetupOwnedWire(&fixture);
    httpserverSplitInitWorkers(tunnelGetState(fixture.http));
    upgrade_fixture      = &fixture;
    upgrade_up_len = upgrade_down_len = 0;
    memoryZero(upgrade_up, sizeof(upgrade_up));
    memoryZero(upgrade_down, sizeof(upgrade_down));
    upgrade_injected         = false;
    upgrade_stop             = stop;
    fixture.prev->fnPayloadD = upgradeResponseSink;
    fixture.next->fnPayloadU = upgradeRequestSink;
    fixture.next->fnInitU    = upgradeDuringNextInit;
    httpserver_tstate_t *ts  = tunnelGetState(fixture.http);
    ts->version_mode         = kHttpVersionModeBoth;
    ts->enable_upgrade       = true;
    char upgrade_protocol[]  = "raw-test";
    ts->upgrade_protocol     = upgrade_protocol;
    tunnelUpstreamInit(fixture.http, fixture.line);
    if (stop == 0)
    {
        twfRequire(lineIsAlive(fixture.line) && lineIsAlive(fixture.service), "raw upgrade closed a live association");
        twfRequire(tunnelIsEnabledForLine(fixture.http, fixture.line), "raw upgrade stopped mapping independent lines");
        twfRequireEqualText(upgrade_up, "ABC", "paused wire disturbed request delivery");
        twfRequire(strstr(upgrade_down, "\r\n\r\nQ") == NULL, "queued upgrade body escaped transport pressure");
        twfRequireEqualText(fixture.trace.seq, "IUuUu", "active HTTP flow signals were not repeatable");
        for (unsigned i = 0; i < 2; ++i)
        {
            tunnelUpstreamResume(fixture.http, fixture.line);
            tunnelDownstreamResume(fixture.http, fixture.service);
        }
        twfRequireEqualText(upgrade_up, "ABCD", "raw upgrade reordered nested request data");
        twfRequireEqualText(upgrade_down,
                            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: raw-test\r\n\r\nQR",
                            "raw response overtook 101 or queued data");
        fixtureFeed(&fixture, "E");
        tunnelDownstreamPayload(fixture.http, fixture.service, upgradeBuffer(fixture.line, "S"));
        twfRequireEqualText(upgrade_up, "ABCDE", "upgrade lost request bytes on the service line");
        for (int step = -1; step <= 0; ++step)
        {
            const size_t charge = kHttpServerUpgradeQueueChargeLimit + step * kSbufAllocationAlignment;
            sbuf_t      *up     = httpTestChargedBuffer(charge);
            sbuf_t      *down   = httpTestChargedBuffer(charge);
            sbufSetLength(up, 1);
            sbufSetLength(down, 1);
            sbufGetMutablePtr(up)[0]   = (uint8_t) ('G' + step);
            sbufGetMutablePtr(down)[0] = (uint8_t) ('U' + step);
            tunnelUpstreamPayload(fixture.http, fixture.line, up);
            tunnelDownstreamPayload(fixture.http, fixture.service, down);
        }
        twfRequireEqualText(upgrade_up, "ABCDEFG", "upgrade rejected a fitting request");
        twfRequireEqualText(upgrade_down + upgrade_down_len - 3, "STU", "upgrade rejected a fitting reply");
        tunnelCloseFrom(fixture.prev, fixture.line, NULL);
        drainUpgradeSiblingClose(&fixture);
        twfRequireEqualU32(fixture.trace.next_finish, 1, "raw wire close did not finish its separate service");
    }
    else
    {
        drainUpgradeSiblingClose(&fixture);
        twfRequire(! lineCanStartWork(fixture.line, fixture.http) &&
                       ! tunnelIsTransparentForLine(fixture.http, fixture.line),
                   "failed upgrade retained a forwarding route");
        twfRequireEqualU32(fixture.trace.prev_finish, 1, "failed upgrade did not finish previous direction");
        twfRequireEqualU32(fixture.trace.next_finish, stop == 1 ? 0 : 1, "failed upgrade violated Finish direction");
    }
    fixtureTeardown(&fixture);
}

static sbuf_t *pendingBuffer(line_t *line, uint32_t capacity, uint32_t length, char value)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), capacity, 0);
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), value, length);
    return buf;
}

static void caseEmptyResponsePayloadDoesNotTerminate(bool queued)
{
    twfSetCase("HttpServer empty response payload is not a final chunk");
    httpserver_chunked_fixture_t fixture;
    if (queued)
        fixtureStartWaiting(&fixture);
    else
        fixtureSetup(&fixture);
    uint8_t wire[128]              = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    httpserver_lstate_t *ls        = lineGetState(fixture.line, fixture.http);
    ls->h1_response_headers_sent   = true;
    ls->h1_headers_parsed          = ! queued;
    const uint32_t lengths[]       = {1, 0, 1};
    const char     values[]        = {'A', 'x', 'B'};
    for (unsigned i = 0; i < ARRAY_SIZE(lengths); ++i)
        tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, lengths[i], values[i]));
    if (queued)
    {
        twfRequire(fixture.trace.capture_len == 0, "waiting HTTP response leaked body bytes");
        ls->h1_headers_parsed = true;
        twfRequire(tunnelReceiverPayloadPending(fixture.http, fixture.line, false), "early bodies entered HttpServer");
        tunnelUnblockDownstreamPayload(fixture.http, fixture.line);
    }
    twfRequireEqualText((char *) wire, "1\r\nA\r\n1\r\nB\r\n", "empty input ended the response");
    bufferbudgetAssertEmpty(&ls->pending_down_budget);
    tunnelCloseFrom(fixture.next, fixture.line, NULL);
    fixture.retired = true;
    twfRequireEqualText((char *) wire, "1\r\nA\r\n1\r\nB\r\n0\r\n\r\n", "Finish did not emit one final chunk");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "response Finish was not forwarded");
    fixtureTeardown(&fixture);
}

static sbuf_t *chunked_payload;
static size_t  chunked_payload_capacity, chunked_payload_headroom;
static bool    chunked_payload_seen, chunked_close_after_payload;

static void chunkedPayloadSink(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twfRequire(! chunked_payload_seen, "HTTP chunk required more than one callback");
    chunked_payload_seen = true;
    if (chunked_payload != NULL)
    {
        twfRequire(buf == chunked_payload, "HTTP chunk replaced a payload with enough headroom and tailroom");
        chunked_payload = NULL;
        twfRequire(sbufGetTotalCapacity(buf) == chunked_payload_capacity,
                   "HTTP chunk suffix changed the payload allocation capacity");
        twfRequire(sbufGetHeadroom(buf) == chunked_payload_headroom,
                   "HTTP chunk suffix changed the expected payload cursor");
    }
    twfRequire(sbufGetRecalculateChecksum(buf), "HTTP chunk suffix lost the payload checksum request");
    twfPrevPayload(prev, line, buf);
    if (chunked_close_after_payload)
        tunnelCloseFrom(prev, line, NULL);
}

static void caseChunkedSuffixTailroom(size_t tailroom, bool shifted, bool separate_prefix, bool close_after_payload)
{
    twfSetCase("HttpServer chunk suffix preserves exact tailroom and callback closure");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    uint8_t wire[kTestLargeBufferSize + 32] = {0};
    fixture.trace.capture                   = wire;
    fixture.trace.capture_capacity          = sizeof(wire) - 1;
    fixture.prev->fnPayloadD                = chunkedPayloadSink;

    sbuf_t *payload = bufferpoolGetBestFit(fixture.env.pool, 64, separate_prefix ? 0 : 32);
    if (shifted)
    {
        sbufWrite(payload, "discard", 7);
        sbufSetLength(payload, 7);
        sbufShiftRight(payload, 7);
    }
    const size_t payload_length = sbufGetWritableCapacity(payload) - tailroom;
    memorySet(sbufGetMutablePtr(payload), 'B', payload_length);
    sbufSetLength(payload, payload_length);
    sbufSetRecalculateChecksum(payload, true);
    twfRequire(sbufGetTailroom(payload) == tailroom, "HTTP chunk fixture did not force exact actual tailroom");

    char prefix[32];
    int  prefix_length = snprintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) payload_length);
    twfRequire(prefix_length > 0 && (size_t) prefix_length < sizeof(prefix), "HTTP chunk fixture prefix overflow");
    twfRequire((sbufGetHeadroom(payload) < (size_t) prefix_length) == separate_prefix,
               "HTTP chunk fixture did not force the selected prefix path");

    const bool in_place            = ! separate_prefix && tailroom >= 2;
    chunked_payload                = in_place ? payload : NULL;
    chunked_payload_capacity       = sbufGetTotalCapacity(payload);
    chunked_payload_headroom       = sbufGetHeadroom(payload) - (separate_prefix ? 0 : (size_t) prefix_length);
    chunked_payload_seen           = false;
    chunked_close_after_payload    = close_after_payload;
    const uint32_t recycled_before = twfRecycleCount();
    const bool     sent            = httpserverTransportSendHttp1Chunk(fixture.http, fixture.line, payload);
    fixture.retired                = close_after_payload;
    twfRequire(sent == ! close_after_payload, "HTTP chunk send ignored downstream callback closure");
    twfRequire(chunked_payload_seen && chunked_payload == NULL, "HTTP chunk replaced or did not transfer its payload");

    uint8_t expected[kTestLargeBufferSize + 32] = {0};
    size_t  expected_length                     = (size_t) prefix_length + payload_length;
    memoryCopy(expected, prefix, (size_t) prefix_length);
    memorySet(expected + prefix_length, 'B', payload_length);
    memoryCopy(expected + expected_length, "\r\n", 2);
    expected_length += 2;
    twfRequire(fixture.trace.capture_len == expected_length && memoryEqual(wire, expected, expected_length),
               "HTTP chunk suffix changed wire bytes or escaped after callback closure");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "HTTP chunk was split across handoffs");
    twfRequireEqualU32(twfRecycleCount() - recycled_before, in_place ? 1 : 2, "HTTP chunk buffers did not settle once");
    twfRequireEqualU32(fixture.trace.next_finish,
                       close_after_payload ? 1 : 0,
                       "HTTP chunk callback closure did not finish next exactly once");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HTTP chunk reflected Finish toward the closed downstream side");
    twfRequire(lineIsAlive(fixture.line) != close_after_payload, "chunk transport ignored its owner close");
    twfRequireEqualU32(twfLineRefCount(fixture.line),
                       close_after_payload ? 1 : 2,
                       "HTTP chunk callback guard leaked a line reference");
    fixtureTeardown(&fixture);
}

static bool submitWaitingPayload(httpserver_chunked_fixture_t *fixture, unsigned mode, sbuf_t *buf)
{
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    if (mode == 4)
    {
        if (! httpserverTransportSendHttp2DataFrame(fixture->http, fixture->line, ls, buf, false))
            httpserverTransportCloseBothDirections(fixture->http, fixture->line, ls);
    }
    else
        tunnelDownstreamPayload(fixture->http, fixture->service ? fixture->service : fixture->line, buf);
    return ls->line != NULL;
}

static void caseWaitingResponseLimit(unsigned mode, bool charge_limit)
{
    twfSetCase("HttpServer readiness queue enforces byte and allocation limits");
    httpserver_chunked_fixture_t fixture;
    const bool                   direct = mode == 0 || mode == 2;
    fixtureSetupOwnedWire(&fixture);
    httpserver_tstate_t *ts = tunnelGetState(fixture.http);
    ts->websocket_enabled   = mode == 2;
    if (! direct)
    {
        ts->version_mode = kHttpVersionModeBoth;
        httpserverSplitInitWorkers(ts);
    }
    tunnelNextUpstreamInit(fixture.prev, fixture.line);
    memoryZero(&fixture.trace, sizeof(fixture.trace));
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    if (! direct)
    {
        fixture.service = ls->service_line;
        lineRef(fixture.service);
        if (mode >= 3)
            ls->runtime_proto = kHttpServerRuntimeHttp2;
    }
    const uint32_t capacity =
        charge_limit ? kHttpServerPendingCharge - sizeof(sbuf_t) - kSbufAllocationAlignment : kHttpServerPendingBytes;
    const uint32_t length = charge_limit ? 1 : capacity;
    twfRequire(submitWaitingPayload(&fixture, mode, pendingBuffer(fixture.line, capacity, length, 'A')),
               "exact waiting limit was refused");
    if (direct)
    {
        twfRequire(tunnelReceiverPayloadPending(fixture.http, fixture.line, false),
                   "response bypassed the request header gate");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
    }
    else
    {
        const buffer_budget_cost_t used = bufferbudgetGetUsage(&ls->pending_down_budget);
        twfRequire(used.bytes == length, "waiting bytes were not charged");
        if (charge_limit)
            twfRequire(used.charge == kHttpServerPendingCharge, "test did not reach the exact allocation limit");
    }
    twfRequire(fixture.trace.prev_payload == 0, "unready response was emitted");
    twfRequire(! submitWaitingPayload(&fixture, mode, pendingBuffer(fixture.line, 1, 1, 'B')),
               "waiting response overflow was accepted");
    fixture.retired = true;
    if (! direct)
        drainUpgradeSiblingClose(&fixture);
    twfRequireEqualText(fixture.trace.seq, direct ? "Ff" : "fF", "overflow lost an initialized side");
    twfRequire(! lineIsAlive(fixture.line), "overflow retained a live managed line");
    fixtureTeardown(&fixture);
}

static void nestedResponseDuringDirectWrite(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twfPrevPayload(prev, line, buf);
    const unsigned callback = twfTrace(prev)->prev_payload;
    if (callback <= 2)
    {
        /* First the response headers, then the complete chunk A. */
        tunnelDownstreamPayload(prev->next, line, pendingBuffer(line, 1, 1, callback == 1 ? 'B' : 'C'));
    }
}

static void caseDirectResponseReentry(void)
{
    twfSetCase("HttpServer serializes nested replies behind ready response headers and a complete chunk");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    uint8_t wire[256]                                                   = {0};
    fixture.trace.capture                                               = wire;
    fixture.trace.capture_capacity                                      = sizeof(wire) - 1;
    fixture.prev->fnPayloadD                                            = nestedResponseDuringDirectWrite;
    ((httpserver_tstate_t *) tunnelGetState(fixture.http))->status_code = 200;
    sbuf_t *body                                                        = pendingBuffer(fixture.line, 1, 1, 'A');
    twfRequire(sbufGetHeadroom(body) == 0, "direct fixture requires the chunk fallback");
    tunnelDownstreamPayload(fixture.http, fixture.line, body);
    const char *separator = strstr((const char *) wire, "\r\n\r\n");
    twfRequire(separator != NULL, "direct response omitted headers");
    twfRequireEqualText(separator + 4,
                        "1\r\nA\r\n1\r\nB\r\n1\r\nC\r\n",
                        "nested response repeated headers or split a ready HTTP/1 chunk");
    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    bufferbudgetAssertEmpty(&ls->pending_down_budget);
    fixtureTeardown(&fixture);
}

static struct
{
    unsigned inject_on;
    unsigned writes;
    uint32_t length;
} response_order;

static void checkResponseOrder(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    const unsigned write = ++response_order.writes;
    if (write >= 2 && write <= 4)
    {
        const char body[] = "ABC";
        twfRequire(sbufGetLength(buf) == 6 && sbufGetRawPtr(buf)[3] == body[write - 2],
                   "waiting response overtook a queued body");
    }
    if (write >= 5)
    {
        const size_t   length = min(response_order.length, (uint32_t) kTunnelPayloadHandoffBytes);
        const uint8_t *bytes  = sbufGetRawPtr(buf);
        char           prefix[16];
        const size_t   n = snprintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) length);
        twfRequire(length && sbufGetLength(buf) == n + length + 2 && memcmp(bytes, prefix, n) == 0 && bytes[n] == 'D' &&
                       memcmp(bytes + n + length - 1, "D\r\n", 3) == 0,
                   "large response changed chunk framing or body");
        response_order.length -= length;
    }
    lineReuseBuffer(line, buf);
    if (write != response_order.inject_on)
        return;
    sbuf_t *next = httpTestChargedBuffer(kHttpServerPendingCharge - 4096);
    sbufSetLength(next, response_order.length);
    memorySet(sbufGetMutablePtr(next), 'D', response_order.length);
    tunnelDownstreamPayload(prev->next, line, next);
    twfRequire(lineCanStartWork(line, prev->next) && response_order.writes == write,
               "ready response ran or was refused during an earlier handoff");
}

static void caseQueuedResponse(void)
{
    for (unsigned write = 1; write <= 2; ++write)
    {
        twfSetCase("HttpServer finishes older responses before a large queued response");
        httpserver_chunked_fixture_t fixture;
        fixtureStartWaiting(&fixture);
        httpserver_lstate_t *ls                                             = lineGetState(fixture.line, fixture.http);
        ((httpserver_tstate_t *) tunnelGetState(fixture.http))->status_code = 200;
        fixture.prev->fnPayloadD                                            = checkResponseOrder;
        ls->h1_headers_parsed                                               = false;
        response_order.inject_on                                            = write;
        response_order.writes                                               = 0;
        response_order.length                                               = kHttpServerPendingBytes - 2;
        for (char body = 'A'; body <= 'C'; ++body)
        {
            tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, 1, body));
        }
        fixtureFeed(&fixture, "GET / HTTP/1.1\r\nHost: unit.test\r\n\r\n");
        twfRequire(response_order.writes == 6 && ! response_order.length, "response drain missed a handoff");
        twfRequire(lineIsAlive(fixture.line) && ! fixture.trace.prev_finish && ! fixture.trace.next_finish,
                   "ready response was charged against the startup queue");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
        fixtureTeardown(&fixture);
    }
}

static void checkWireResponse(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    checkResponseOrder(prev, wire, buf);
    if (response_order.length == 0)
        tunnelNextUpstreamPause(prev, wire);
}

static void fixtureOpenWire(httpserver_chunked_fixture_t *fixture, bool websocket)
{
    fixtureSetupOwnedWire(fixture);
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->version_mode        = kHttpVersionModeBoth;
    ts->websocket_enabled   = websocket;
    httpserverSplitInitWorkers(ts);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    fixture->service        = ls->service_line;
    lineRef(fixture->service);
    fixtureFeed(fixture,
                websocket ? "GET / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                          : "GET / HTTP/1.1\r\nHost: unit.test\r\n\r\n");
    twfRequire(ls->h1_headers_parsed && ls->websocket_active == websocket, "wire opening failed");
    ls->h1_response_headers_sent = true;
    memoryZero(&fixture->trace, sizeof(fixture->trace));
}

static void caseBlockedWireResponse(bool finish)
{
    twfSetCase("HttpServer paces large HTTP/1 service output and honors the final transport Pause");
    httpserver_chunked_fixture_t fixture;
    fixtureOpenWire(&fixture, false);
    fixture.prev->fnPayloadD = checkWireResponse;
    response_order.writes    = 4;
    response_order.inject_on = 0;
    response_order.length    = 4 * kTunnelPayloadHandoffBytes;
    sbuf_t *buf              = httpTestChargedBuffer(response_order.length + 4096);
    sbufSetLength(buf, response_order.length);
    memorySet(sbufGetMutablePtr(buf), 'D', response_order.length);
    tunnelBlockDownstreamPayload(fixture.prev, fixture.line);
    tunnelDownstreamPayload(fixture.http, fixture.service, buf);
    httpTestSettle(fixture.env.loop);
    twfRequire(lineCanStartWork(fixture.line, fixture.http) && response_order.writes == 4 &&
                   tunnelPayloadPending(fixture.line, false),
               "blocked wire lost a ready response");
    twfRequireEqualText(fixture.trace.seq, "U", "blocked wire missed source pressure");
    if (finish)
    {
        tunnelCloseFrom(fixture.next, fixture.service, NULL);
        drainUpgradeSiblingClose(&fixture);
        twfRequire(! lineIsAlive(fixture.line) && response_order.writes == 4,
                   "service Finish waited for a blocked HTTP/1 response");
    }
    else
    {
        tunnelUnblockDownstreamPayload(fixture.prev, fixture.line);
        httpTestSettle(fixture.env.loop);
        twfRequire(response_order.writes == 8 && response_order.length == 0, "wire lost a chunk");
        twfRequireEqualText(fixture.trace.seq, "U", "last-write Pause escaped the local output hold");
        tunnelNextUpstreamResume(fixture.prev, fixture.line);
        twfRequireEqualText(fixture.trace.seq, "UR", "transport Resume did not release service");
        fixture.retired = false;
    }
    fixtureTeardown(&fixture);
}

static void caseBlockedWebSocketResponse(void)
{
    twfSetCase("a large WebSocket response waits for an idle wire and stays one frame");
    httpserver_chunked_fixture_t fixture;
    fixtureOpenWire(&fixture, true);
    const unsigned size            = 4U << 20;
    const uint8_t  header[]        = {0x82, 127, 0, 0, 0, 0, 0, 0x40, 0, 0};
    fixture.trace.capture_capacity = size + sizeof(header);
    fixture.trace.capture          = memoryAllocateZero(fixture.trace.capture_capacity);
    tunnelBlockDownstreamPayload(fixture.prev, fixture.line);
    tunnelDownstreamPayload(fixture.http, fixture.service, pendingBuffer(fixture.service, size, size, 'W'));
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(fixture.trace.seq, "U", "a blocked wire did not hold the service");
    twfRequire(! tunnelPayloadPending(fixture.line, false), "a large frame was parked in the dispatcher");
    tunnelUnblockDownstreamPayload(fixture.prev, fixture.line);
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(fixture.trace.seq, "UpR", "the wire did not deliver one frame before Resume");
    twfRequire(fixture.trace.capture_len == size + sizeof(header) &&
                   memcmp(fixture.trace.capture, header, sizeof(header)) == 0 &&
                   fixture.trace.capture[sizeof(header)] == 'W' &&
                   fixture.trace.capture[fixture.trace.capture_len - 1] == 'W',
               "the wire truncated or changed the WebSocket frame");
    memoryFree(fixture.trace.capture);
    fixture.retired = false;
    fixtureTeardown(&fixture);
}

static unsigned finish_on_write;

static void finishFromPause(tunnel_t *next, line_t *line)
{
    tunnelCloseFrom(next, line, NULL);
    twfRequire(! lineCanStartWork(line, next) && lineTunnelIsAttached(line, next->prev),
               "service close entered the opposite direction during Pause");
}

static void pauseDuringResponse(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twfPrevPayload(prev, line, buf);
    if (twfTrace(prev)->prev_payload == 1)
        tunnelDownstreamPayload(prev->next, line, pendingBuffer(line, 1, 1, 'B'));
    if (twfTrace(prev)->prev_payload == finish_on_write)
        tunnelNextUpstreamPause(prev, line);
}

static void caseFinishDuringResponse(bool queued, bool during_body)
{
    twfSetCase("HttpServer completes accepted HTTP/1 bytes synchronously on Finish during a response");
    httpserver_chunked_fixture_t fixture;
    fixtureSetupOwnedWire(&fixture);
    uint8_t wire[24576]            = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    fixture.prev->fnPayloadD       = pauseDuringResponse;
    fixture.next->fnPauseU         = finishFromPause;
    httpserver_tstate_t *ts        = tunnelGetState(fixture.http);
    ts->status_code                = 200;
    /* A response header larger than the pool tier must also be handed off
     * whole before a callback can start final output. */
    char field[kTestLargeBufferSize + 1] = {0};
    memorySet(field, 'x', sizeof(field) - 1);
    cJSON *headers = cJSON_CreateObject();
    twfRequire(cJSON_AddStringToObject(headers, "X-Test", field) != NULL, "test response header setup failed");
    ts->headers     = headers;
    finish_on_write = during_body ? 2 : 1;
    tunnelUpstreamInit(fixture.http, fixture.line);
    const char *request = "POST / HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 1\r\n\r\n";
    if (! queued)
        fixtureFeed(&fixture, request);
    const unsigned length = during_body ? 16373 : 1;
    tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, length, length, 'A'));
    if (queued)
        fixtureFeed(&fixture, request);
    const char *body = strstr((const char *) wire, "\r\n\r\n");
    twfRequire(body != NULL, "response headers were truncated");
    body += 4;
    if (during_body)
    {
        twfRequire(strncmp(body, "3ff4\r\n", 6) == 0, "unexpected fallback chunk length");
        body += 6;
        twfRequire(strspn(body, "A") == 16372, "incomplete first response chunk");
        body += 16372;
        twfRequire(strncmp(body, "\r\n", 2) == 0, "truncated first response chunk suffix");
        body += 2;
    }
    /* A direct B has already entered the writer before Pause. During
     * replay the Pause reblocks B and the backend then finishes. */
    twfRequireEqualText(body,
                        queued ? "1\r\nA\r\n0\r\n\r\n" : "1\r\nA\r\n1\r\nB\r\n0\r\n\r\n",
                        "Finish lost a ready response or sent blocked data");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "response did not finish exactly once");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "response reflected Finish toward its sender");
    fixtureTeardown(&fixture);
    cJSON_Delete(headers);
}

static void closeDuringUpgrade(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    twfPrevPayload(prev, line, buf);
    tunnelCloseFrom(prev, line, NULL);
}

static void caseFinishDuringWebSocketUpgrade(bool wire_closes)
{
    twfSetCase("HttpServer cancels reblocked data on Finish during the WebSocket reply");
    httpserver_chunked_fixture_t fixture;
    fixtureSetupOwnedWire(&fixture);
    uint8_t wire[512]              = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    fixture.prev->fnPayloadD       = wire_closes ? closeDuringUpgrade : pauseDuringResponse;
    fixture.next->fnPauseU         = finishFromPause;
    ((httpserver_tstate_t *) tunnelGetState(fixture.http))->websocket_enabled = true;
    finish_on_write                                                           = 1;
    tunnelUpstreamInit(fixture.http, fixture.line);
    tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, 1, 'A'));
    fixtureFeed(&fixture,
                "GET / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    const uint8_t expected[] = {0x88, 0};
    const char   *separator  = strstr((const char *) wire, "\r\n\r\n");
    twfRequire(separator != NULL, "missing WebSocket response headers");
    const size_t body_length = fixture.trace.capture_len - (size_t) (separator + 4 - (const char *) wire);
    if (wire_closes)
        twfRequire(body_length == 0, "WebSocket frames escaped after the wire closed");
    else
        twfRequire(body_length == sizeof(expected) && memcmp(separator + 4, expected, sizeof(expected)) == 0,
                   "WebSocket Close lost its place after replay stopped");
    twfRequireEqualU32(fixture.trace.prev_finish, wire_closes ? 0 : 1, "WebSocket did not settle the wire once");
    twfRequireEqualU32(fixture.trace.next_finish, wire_closes ? 1 : 0, "WebSocket did not settle the backend once");
    fixtureTeardown(&fixture);
}

static unsigned pending_drain_mode;
static bool     pending_header_seen, pending_body_seen;

static void pendingDrainSink(tunnel_t *prev, line_t *line, sbuf_t *buf)
{
    tunnel_t            *http   = prev->next;
    httpserver_lstate_t *ls     = lineGetState(line, http);
    bool                 body_a = sbufGetLength(buf) == 6 && memcmp(sbufGetRawPtr(buf), "1\r\nA\r\n", 6) == 0;
    twfPrevPayload(prev, line, buf);
    if (! pending_header_seen)
    {
        pending_header_seen = true;
        twfRequire(tunnelReceiverPayloadPending(http, line, false), "the second body escaped the replay gate");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
        if (pending_drain_mode == 1)
        {
            tunnelDownstreamPayload(
                http, line, pendingBuffer(line, kHttpServerPendingBytes, kHttpServerPendingBytes, 'X'));
            return;
        }
        if (pending_drain_mode == 2)
        {
            tunnelCloseFrom(prev, line, NULL);
            return;
        }
        tunnelDownstreamPayload(http, line, pendingBuffer(line, 1, 1, 'C'));
    }
    else if (body_a && ! pending_body_seen)
    {
        pending_body_seen = true;
        twfRequire(tunnelReceiverPayloadPending(http, line, false), "a newer body overtook the suffix");
        if (pending_drain_mode == 3)
        {
            tunnelCloseFrom(prev, line, NULL);
            return;
        }
        tunnelDownstreamPayload(http, line, pendingBuffer(line, 1, 1, 'D'));
    }
}

static void casePendingDrainReentry(unsigned mode)
{
    twfSetCase("HttpServer response drain preserves FIFO, bounds and callback lifetime");
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
    uint8_t wire[1024]             = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    httpserver_lstate_t *ls        = lineGetState(fixture.line, fixture.http);
    httpserver_tstate_t *ts        = tunnelGetState(fixture.http);
    ts->status_code                = 200;
    ls->h1_headers_parsed          = false;
    for (char value = 'A'; value <= 'B'; ++value)
        tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, 1, value));
    twfRequire(fixture.trace.prev_payload == 0, "queued payload bypassed request readiness");
    fixture.prev->fnPayloadD = pendingDrainSink;
    pending_drain_mode       = mode;
    pending_header_seen = pending_body_seen = false;
    fixtureFeed(&fixture, "GET / HTTP/1.1\r\nHost: unit.test\r\n\r\n");
    twfRequire(lineIsAlive(fixture.line) == (mode == 0), "unexpected response lifetime");
    if (mode == 0)
    {
        const char *body = strstr((char *) wire, "\r\n\r\n");
        twfRequire(body != NULL, "response header terminator missing");
        twfRequireEqualText(
            body + 4, "1\r\nA\r\n1\r\nB\r\n1\r\nC\r\n1\r\nD\r\n", "nested response overtook the pending FIFO");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
        twfRequire(ls->response_body == NULL, "response cursor survived replay");
    }
    else
    {
        fixture.retired = true;
        twfRequireEqualU32(fixture.trace.next_finish, 1, "closing header callback did not finish next");
        twfRequireEqualU32(fixture.trace.prev_finish, mode == 1 ? 1 : 0, "closing header callback reflected Finish");
        twfRequireEqualU32(fixture.trace.prev_payload, mode == 3 ? 2 : 1, "body escaped after callback closure");
    }
    fixtureTeardown(&fixture);
}

int main(void)
{
    logger_t *logger = createNetworkLogger(NULL, false);
    twfRequire(logger != NULL, "network logger setup failed");
    loggerSetHandler(logger, captureMethodLog);
    caseFinishDuringResponse(false, false);
    caseFinishDuringResponse(true, false);
    caseFinishDuringResponse(false, true);
    caseFinishDuringResponse(true, true);
    caseFinishDuringWebSocketUpgrade(false);
    caseFinishDuringWebSocketUpgrade(true);
    for (unsigned http2 = 0; http2 < 2; ++http2)
    {
        caseMethodMismatchDiagnostics(http2 != 0, "PUT", "PUT");
        /* Fit the HTTP/2 parser's 15-byte method field so this tests redaction, not truncation. */
        caseMethodMismatchDiagnostics(http2 != 0, "PRIVATE-123", "<unknown>");
        for (unsigned websocket = 0; websocket < 2; ++websocket)
        {
            casePathMatching(http2 != 0, websocket != 0, 2047, true);
            casePathMatching(http2 != 0, websocket != 0, 2048, true);
            casePathMatching(http2 != 0, websocket != 0, 2048, false);
        }
    }
    caseChunkedSuffixTailroom(2, false, false, false);
    caseChunkedSuffixTailroom(1, true, false, false);
    caseChunkedSuffixTailroom(0, false, false, false);
    caseChunkedSuffixTailroom(0, false, true, false);
    caseChunkedSuffixTailroom(1, true, false, true);
    caseChunkedSuffixTailroom(0, false, true, true);
    caseDirectResponseReentry();
    caseQueuedResponse();
    caseBlockedWireResponse(false);
    caseBlockedWireResponse(true);
    caseBlockedWebSocketResponse();
    for (unsigned mode = 0; mode < 4; ++mode)
        casePendingDrainReentry(mode);
    for (unsigned mode = 0; mode < 5; ++mode)
        for (unsigned charge_limit = 0; charge_limit < 2; ++charge_limit)
            caseWaitingResponseLimit(mode, charge_limit != 0);
    caseEmptyResponsePayloadDoesNotTerminate(false);
    caseEmptyResponsePayloadDoesNotTerminate(true);
    for (unsigned stop = 0; stop < 4; ++stop)
        caseCustomUpgradeKeepsIndependentLifetimes(stop);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseHeaderLimitExcludesDeliveredBody(mode);
    caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes();
    caseDeclinedBodylessUpgrade();
    caseBodylessRequestStaysOpenForResponse();
    networkloggerDestroy();
    return 0;
}
