/*
 * Covers: httpserver chunked terminator; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes,
 * caseBodylessRequestStaysOpenForResponse, caseHeaderLimitExcludesDeliveredBody,
 * caseCustomUpgradeKeepsIndependentLifetimes, caseChunkedSuffixTailroom,
 * HTTP/1 and HTTP/2 method diagnostics, complete paths and WebSocket subprotocol offers.
 * CTest: waterwall.httpserver_chunked_terminator_unit
 */
/*
 * A terminating HTTP/1.1 chunk can arrive separately from the empty trailer
 * line. The parser must resume trailer scanning without spinning, and body end
 * in single mode must leave the Waterwall line open.
 */
#include "HttpServer/structure.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "loggers/network_logger.h"
#include "net/tunnel_flow_advanced.h"
#include "wendian.h"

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
    httpserverSplitInitWorkers(tunnelGetState(fixture->http));

    fixture->http->fnInitU    = httpserverTunnelUpstreamInit;
    fixture->http->fnPayloadU = httpserverTunnelUpstreamPayload;
    fixture->http->fnPayloadD = httpserverTunnelDownstreamPayload;
    fixture->http->onRetryDownstream = httpserverWireReady;
    fixture->http->fnFinishU  = httpserverTunnelUpstreamFinish;
    fixture->http->onProtocolProgress = httpserverProgress;
    fixture->http->onLineCleanup = httpserverCleanupLine;
    fixture->http->fnFinishD         = httpserverTunnelDownstreamFinish;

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

static void fixtureFeed(httpserver_chunked_fixture_t *fixture, const char *bytes)
{
    const uint32_t len = (uint32_t) strlen(bytes);
    sbuf_t        *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(buf, len);
    sbufWrite(buf, bytes, len);
    tunnelUpstreamPayload(fixture->http, fixture->line, buf);
}

static void fixtureSetup(httpserver_chunked_fixture_t *fixture)
{
    fixtureStartWaiting(fixture);
    fixtureFeed(fixture, "POST / HTTP/1.1\r\nHost: unit.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    twfRequire(fixture->trace.next_init == 1 && lineTunnelIsAttached(fixture->line, fixture->next),
               "valid request did not initialize service on the wire");
    memoryZero(&fixture->trace, sizeof(fixture->trace));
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
        tunnelCloseFrom(fixture->prev, fixture->line);
    }
    httpTestSettle(fixture->env.loop);
    httpserverSplitDestroyWorkers(tunnelGetState(fixture->http));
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
    twfRequire(! tunnelInputHasItem(fixture.http, fixture.line, true), "HttpServer retained chunk trailer bytes");

    fixtureFeed(&fixture, "x");

    twfRequire(! tunnelInputHasItem(fixture.http, fixture.line, true),
               "HttpServer buffered bytes after request completion");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "HttpServer forwarded trailing request bytes");

    fixtureTeardown(&fixture);
}

static void caseDeclinedBodylessUpgrade(void)
{
    twfSetCase("HttpServer closes a declined upgrade before waiting for a body");
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
    fixtureFeed(&fixture,
                "POST / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n");
    twfRequire(fixture.trace.prev_finish == 1 && ! fixture.trace.next_finish && ! fixture.trace.next_init &&
                   fixture.trace.next_payload == 0,
               "declined bodyless upgrade left the peer or backend waiting");
    fixture.retired = true;
    fixtureTeardown(&fixture);
}

static void caseBodylessRequestStaysOpenForResponse(void)
{
    twfSetCase("HttpServer bodyless request remains open for response");

    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);

    httpserver_lstate_t *ls = lineGetState(fixture.line, fixture.http);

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

/* Stop at the header boundary to inspect the untouched body in the
 * same protected slot as the production parser. */
static bool           header_accepted;
static size_t         header_body_bytes;
static input_result_t inspectHeader(tunnel_t *t, line_t *l, input_t *input)
{
    stream_input_t *wire = inputStream(input);
    header_accepted      = httpserverTransportHandleHttp1RequestHeaderPhase(t, l, lineGetState(l, t));
    header_body_bytes    = streamAvailable(wire);
    if (header_accepted && header_body_bytes)
    {
        if (header_body_bytes > 1)
            streamConsume(wire, header_body_bytes - 1);
        const uint8_t *tail = streamPeek(wire, 1);
        twfRequire(tail && *tail == 'b', "header parsing changed the trailing body");
    }
    return kInputReady;
}

static void caseHeaderLimitExcludesDeliveredBody(unsigned mode)
{
    twfSetCase("HttpServer checks header size separately from a large delivered body");
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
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
    fixture.http->fnPayloadU = inspectHeader;
    tunnelUpstreamPayload(fixture.http, fixture.line, input);
    twfRequire(header_accepted == (mode == 0), "HTTP header admission used the complete delivery length");
    if (header_accepted)
    {
        twfRequire(ls->h1_headers_parsed, "valid coalesced HTTP headers were not parsed");
        twfRequire(header_body_bytes == length - header_length &&
                       tunnelInputBytes(fixture.http, fixture.line, true) == 1,
                   "header parsing lost or consumed the following body");
    }
    fixtureTeardown(&fixture);
}

static bool fixtureAcceptsRequest(httpserver_chunked_fixture_t *fixture, bool http2, const char *method,
                                  const char *path, const char *first_offer, const char *second_offer)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    const char          *offers[] = {first_offer, second_offer};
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
        nghttp2_nv headers[6 + ARRAY_SIZE(offers)] = {
            {(uint8_t *) ":method", (uint8_t *) method, 7, strlen(method), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":path", (uint8_t *) path, 5, strlen(path), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":authority", (uint8_t *) "unit.test", 10, 9, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) ":protocol", (uint8_t *) "websocket", 9, 9, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *) "sec-websocket-version", (uint8_t *) "13", 21, 2, NGHTTP2_NV_FLAG_NONE},
        };
        size_t count = ts->websocket_enabled ? 6 : 4;
        for (size_t i = 0; i < ARRAY_SIZE(offers); ++i)
            if (offers[i])
                headers[count++] = (nghttp2_nv) {(uint8_t *) "sec-websocket-protocol",
                                                 (uint8_t *) offers[i],
                                                 22,
                                                 strlen(offers[i]),
                                                 NGHTTP2_NV_FLAG_NONE};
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
    const char *extra  = ts->websocket_enabled ? "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                                                 "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                                                 "Sec-WebSocket-Version: 13"
                                               : "";
    size_t      length = 0;
    twfRequire(stringAppendFormat(
                   request, sizeof(request), &length, "%s %s HTTP/1.1\r\nHost: unit.test%s", method, path, extra),
               "HTTP/1 fixture request overflow");
    for (size_t i = 0; i < ARRAY_SIZE(offers); ++i)
        if (offers[i])
            twfRequire(
                stringAppendFormat(request, sizeof(request), &length, "\r\nSec-WebSocket-Protocol: %s", offers[i]),
                "HTTP/1 fixture offer overflow");
    twfRequire(stringAppendFormat(request, sizeof(request), &length, "\r\n\r\n"), "HTTP/1 fixture terminator overflow");
    ls->h1_headers_parsed = false;
    sbuf_t *input         = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(input, length);
    sbufWrite(input, request, length);
    fixture->http->fnPayloadU = inspectHeader;
    tunnelUpstreamPayload(fixture->http, fixture->line, input);
    return header_accepted;
}

static void casePathMatching(bool http2, bool websocket, size_t length, bool match)
{
    twfSetCase(http2 ? "HttpServer checks the complete HTTP/2 path" : "HttpServer checks the complete HTTP/1 path");
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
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
    twfRequire(fixtureAcceptsRequest(&fixture, http2, method, path, NULL, NULL) == match,
               "long path comparison failed");
    memoryFree(ts->expected_path);
    fixtureTeardown(&fixture);
}

static void checkWebSocketOffer(bool http2, char *expected, const char *first, const char *second, bool match)
{
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
    char                 path[] = "/";
    httpserver_tstate_t *ts     = tunnelGetState(fixture.http);
    ts->expected_path           = path;
    ts->websocket_enabled       = true;
    ts->websocket_subprotocol   = expected;
    twfRequire(fixtureAcceptsRequest(&fixture, http2, http2 ? "CONNECT" : "GET", path, first, second) == match,
               "WebSocket negotiation did not compare the complete offered tokens");
    if (http2)
    {
        const httpserver_lstate_t *ls     = lineGetState(fixture.line, fixture.http);
        const size_t               length = (first ? strlen(first) : 0) + (second ? strlen(second) : 0);
        twfRequire(ls->websocket_h2_subprotocol_length == length, "HTTP/2 lost offered field lengths");
    }
    else
    {
        twfRequire(fixture.trace.next_init == (unsigned) match && (fixture.trace.prev_payload != 0) == match,
                   "HTTP/1 WebSocket response or service Init disagreed with the subprotocol offer");
    }
    fixtureTeardown(&fixture);
}

static void caseWebSocketSubprotocol(bool http2)
{
    twfSetCase(http2 ? "HttpServer HTTP/2 WebSocket subprotocol offers"
                     : "HttpServer HTTP/1 WebSocket subprotocol offers");
    char expected[257], offered[272];
    memorySet(expected, 'a', 255);
    expected[255] = '\0';
    checkWebSocketOffer(http2, expected, expected, NULL, true);
    snprintf(offered, sizeof(offered), "%sb", expected);
    checkWebSocketOffer(http2, expected, offered, NULL, false);
    expected[255] = 'b';
    expected[256] = '\0';
    checkWebSocketOffer(http2, expected, offered, NULL, true);
    offered[255] = 'c';
    checkWebSocketOffer(http2, expected, offered, NULL, false);
    snprintf(offered, sizeof(offered), "%s, \tChat", expected);
    char chat[] = "chat";
    checkWebSocketOffer(http2, chat, offered, NULL, false);
    checkWebSocketOffer(http2, chat, "other", offered, false);
    checkWebSocketOffer(http2, chat, "Chat", "chat \t, other", true);
    snprintf(offered, sizeof(offered), "%s, \tchat", expected);
    checkWebSocketOffer(http2, chat, offered, NULL, true);
    checkWebSocketOffer(http2, chat, offered, "other", true);
    checkWebSocketOffer(http2, chat, "other", offered, true);
    checkWebSocketOffer(http2, chat, "chats", "other", false);
    checkWebSocketOffer(http2, chat, NULL, NULL, false);
}

static void caseMethodMismatchDiagnostics(bool http2, const char *method, const char *expected_label)
{
    twfSetCase(http2 ? "HttpServer HTTP/2 method rejection diagnostics"
                     : "HttpServer HTTP/1 method rejection diagnostics");
    httpserver_chunked_fixture_t fixture;
    fixtureStartWaiting(&fixture);
    httpserver_tstate_t *ts                = tunnelGetState(fixture.http);
    char                 expected_method[] = "GET";
    ts->expected_method                    = expected_method;
    method_log_count                       = 0;
    method_log[0]                          = '\0';
    twfRequire(! fixtureAcceptsRequest(&fixture, http2, method, "/", NULL, NULL), "method mismatch was accepted");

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

static input_result_t upgradeRequestSink(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(line == upgrade_fixture->line && upgrade_fixture->trace.next_init == 1,
               "raw tail arrived before service Init or on a different line");
    twfRequire(upgrade_up_len + sbufGetLength(buf) < sizeof(upgrade_up), "raw request capture overflow");
    memoryCopy(upgrade_up + upgrade_up_len, sbufGetRawPtr(buf), sbufGetLength(buf));
    upgrade_up_len += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
    if (upgrade_up_len == 1 && upgrade_stop == 1)
        tunnelCloseFrom(next, line);
    return kInputReady;
}

static input_result_t upgradeResponseSink(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(upgrade_down_len + sbufGetLength(buf) < sizeof(upgrade_down), "raw response capture overflow");
    memoryCopy(upgrade_down + upgrade_down_len, sbufGetRawPtr(buf), sbufGetLength(buf));
    upgrade_down_len += sbufGetLength(buf);
    lineReuseBuffer(line, buf);
    if (! upgrade_injected)
    {
        upgrade_injected = true;
        twfRequire(strstr(upgrade_down, "HTTP/1.1 101 ") == upgrade_down, "service banner preceded the 101");
        if (! upgrade_stop)
        {
            fixtureFeed(upgrade_fixture, "B");
            tunnelHoldPressure(prev, line, false);
        }
    }
    return kInputReady;
}

static void upgradeDuringNextInit(tunnel_t *next, line_t *line)
{
    twfRequire(line == upgrade_fixture->line && ! upgrade_up_len, "raw Upgrade started service on another line");
    twfNextInit(next, line);
    tunnelPrevDownstreamPayload(next, line, upgradeBuffer(line, "Q"));
}

static void caseCustomUpgrade(unsigned stop)
{
    twfSetCase("HttpServer custom Upgrade submits 101 before service greeting and delivers the coalesced tail");
    httpserver_chunked_fixture_t fixture;
    fixtureSetupOwnedWire(&fixture);
    upgrade_fixture = &fixture;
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
    tunnelNextUpstreamInit(fixture.prev, fixture.line);
    fixtureFeed(&fixture, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: raw-test\r\n");
    twfRequire(! fixture.trace.next_init && ! upgrade_down_len, "incomplete Upgrade exposed the backend");
    fixtureFeed(&fixture, "\r\nA");
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(upgrade_down,
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: raw-test\r\n\r\nQ",
                        "raw response overtook 101 or lost the service greeting");
    twfRequireEqualText(upgrade_up, stop ? "A" : "AB", "raw Upgrade lost or reordered request bytes");
    if (stop == 0)
    {
        twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false),
                   "raw service missed transport pressure at startup");
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
        twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false), "raw service retained pressure");
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, upgradeBuffer(fixture.line, "R"));
        fixtureFeed(&fixture, "C");
        for (int step = -1; step <= 0; ++step)
        {
            const size_t charge = (2U << 20) + step * kSbufAllocationAlignment;
            sbuf_t      *up     = httpTestChargedBuffer(charge);
            sbuf_t      *down   = httpTestChargedBuffer(charge);
            sbufSetLength(up, 1);
            sbufSetLength(down, 1);
            sbufGetMutablePtr(up)[0]   = (uint8_t) ('E' + step);
            sbufGetMutablePtr(down)[0] = (uint8_t) ('T' + step);
            tunnelNextUpstreamPayload(fixture.prev, fixture.line, up);
            tunnelPrevDownstreamPayload(fixture.next, fixture.line, down);
        }
        twfRequireEqualText(upgrade_up, "ABCDE", "upgrade rejected a fitting request");
        twfRequireEqualText(upgrade_down + upgrade_down_len - 4, "QRST", "upgrade rejected a fitting reply");
        tunnelCloseFrom(fixture.prev, fixture.line);
        twfRequireEqualU32(fixture.trace.next_finish, 1, "raw wire close did not finish its service");
    }
    else if (stop == 1)
        twfRequire(! lineIsAlive(fixture.line) && fixture.trace.prev_finish == 1 && ! fixture.trace.next_finish,
                   "raw backend Finish was reflected");
    else
    {
        sbuf_t *oversize = httpTestChargedBuffer(32U << 20);
        sbufSetLength(oversize, 1);
        sbufWrite(oversize, "x", 1);
        if (stop == 2)
            tunnelNextUpstreamPayload(fixture.prev, fixture.line, oversize);
        else
            tunnelPrevDownstreamPayload(fixture.next, fixture.line, oversize);
        twfRequire(lineIsAlive(fixture.line) &&
                       (stop == 2 ? upgrade_up[1] == 'x' : upgrade_down[upgrade_down_len - 1] == 'x'),
                   "raw upgrade rejected a byte on large backing storage");
        tunnelCloseFrom(fixture.prev, fixture.line);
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
    fixtureSetup(&fixture);
    if (queued)
        tunnelHoldDownstreamInput(fixture.http, fixture.line);
    uint8_t wire[128]              = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    httpserver_lstate_t *ls        = lineGetState(fixture.line, fixture.http);
    ls->h1_response_headers_sent   = true;
    const uint32_t lengths[]       = {1, 0, 1};
    const char     values[]        = {'A', 'x', 'B'};
    for (unsigned i = 0; i < ARRAY_SIZE(lengths); ++i)
        tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, lengths[i], values[i]));
    if (queued)
    {
        twfRequire(fixture.trace.capture_len == 0, "waiting HTTP response leaked body bytes");
        twfRequire(tunnelReceiverPayloadPending(fixture.http, fixture.line, false), "early bodies entered HttpServer");
        tunnelReleaseDownstreamInput(fixture.http, fixture.line);
    }
    twfRequireEqualText((char *) wire, "1\r\nA\r\n1\r\nB\r\n", "empty input ended the response");
    bufferbudgetAssertEmpty(&ls->pending_down_budget);
    tunnelCloseFrom(fixture.next, fixture.line);
    fixture.retired = true;
    twfRequireEqualText((char *) wire, "1\r\nA\r\n1\r\nB\r\n0\r\n\r\n", "Finish did not emit one final chunk");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "response Finish was not forwarded");
    fixtureTeardown(&fixture);
}

static sbuf_t *chunked_payload;
static size_t  chunked_payload_capacity, chunked_payload_headroom;
static bool    chunked_payload_seen, chunked_close_after_payload;

static input_result_t chunkedPayloadSink(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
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
    twfRecordPrevPayload(prev, line, buf);
    if (chunked_close_after_payload)
        tunnelCloseFrom(prev, line);
    return kInputReady;
}

static void caseChunkedSuffixTailroom(size_t tailroom, bool shifted, bool separate_prefix, bool close_after_payload)
{
    twfSetCase("HttpServer chunk suffix preserves exact tailroom and callback closure");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureFeed(&fixture, "0\r\n\r\n");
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

static void caseChunkHandoff(bool cross_line, size_t consumed, size_t charge)
{
    twfSetCase("HTTP/1 chunk framing counts recovered headroom and retained charge");
    twf_worker_env_t env;
    /* A large pooled replacement would exceed the charge limit itself. */
    twfWorkerEnvSetup(&env, kTunnelStreamHandoffCharge, 32);
    const size_t length = kTunnelPayloadHandoffBytes - 2;
    sbuf_t      *body   = httpTestChargedBuffer(charge);
    memorySet(sbufAppendSpaceInPlace(body, consumed + length), 'D', consumed + length);
    sbufShiftRight(body, consumed);
    sbufSetRecalculateChecksum(body, true);
    const uint32_t recycled = twfRecycleCount();
    sbuf_t        *chunk    = http1TakeChunk(env.pool, &body, cross_line, false);
    const bool     reuse    = ! consumed && charge == kTunnelStreamHandoffCharge;
    twfRequire(! body && tunnelStreamBufferFits(chunk) && sbufGetRecalculateChecksum(chunk),
               "HTTP/1 chunk lost its body or exceeded the handoff limit");
    twfRequireEqualU32(twfRecycleCount() - recycled, reuse ? 0 : 1, "unexpected HTTP chunk replacement");
    const uint8_t *wire = sbufGetRawPtr(chunk);
    twfRequire(sbufGetLength(chunk) == 7 + length + 2 && memoryEqual(wire, "ffffe\r\nD", 8) &&
                   memoryEqual(wire + 7 + length - 1, "D\r\n", 3),
               "HTTP/1 chunk changed its size line, body or terminator");
    bufferpoolReuseBuffer(env.pool, chunk);
    twfWorkerEnvTeardown(&env);
}

static void fixtureOpenWire(httpserver_chunked_fixture_t *fixture, bool websocket);

static void caseWaitingResponseLimit(bool websocket, bool overflow)
{
    twfSetCase("HttpServer applies the shared queue charge on a live paused response path");
    httpserver_chunked_fixture_t fixture;
    fixtureOpenWire(&fixture, websocket);
    tunnelHoldDownstreamInput(fixture.http, fixture.line);
    const size_t overhead  = sizeof(sbuf_t) + kSbufAllocationAlignment + tunnelQueuedEventSize();
    size_t       remaining = kLinePayloadLimit;
    while ((remaining - overhead) % kCpuLineCacheSize)
    {
        sbuf_t *prefix = twfTrackAcquired(sbufCreateWithPadding(kCpuLineCacheSize, 0));
        remaining -= sbufGetQueueCharge(prefix) + tunnelQueuedEventSize();
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, prefix);
    }
    sbuf_t *large = twfTrackAcquired(sbufCreateWithPadding(remaining - overhead, 0));
    sbufSetLength(large, 1);
    sbufWrite(large, "A", 1);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, large);
    twfRequire(tunnelReceiverPayloadPending(fixture.http, fixture.line, false) &&
                   lineQueuedCost(fixture.line, false).charge == kLinePayloadLimit && ! fixture.trace.prev_payload,
               "the exact shared charge limit did not park a response");
    if (overflow)
    {
        tunnelPrevDownstreamPayload(fixture.next, fixture.line, pendingBuffer(fixture.line, 1, 1, 'B'));
        twfRequire(! lineIsAlive(fixture.line) && fixture.line->aborting && ! fixture.trace.prev_finish &&
                       ! fixture.trace.next_finish,
                   "response overflow sent a graceful ending");
    }
    else
    {
        tunnelReleaseDownstreamInput(fixture.http, fixture.line);
        httpTestSettle(fixture.env.loop);
        twfRequire(lineIsAlive(fixture.line) && ! lineQueuedCost(fixture.line, false).charge &&
                       fixture.trace.prev_payload,
                   "the admitted response failed to replay on release");
        fixture.retired = false;
    }
    fixtureTeardown(&fixture);
}

static input_result_t nestedResponseDuringDirectWrite(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, line, buf);
    const unsigned callback = twfTrace(prev)->prev_payload;
    if (callback <= 2)
    {
        /* First the response headers, then the complete chunk A. */
        tunnelDownstreamPayload(prev->next, line, pendingBuffer(line, 1, 1, callback == 1 ? 'B' : 'C'));
    }
    return kInputReady;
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

static void recordResponse(tunnel_t *prev, line_t *line, sbuf_t *buf)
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
        const size_t   length = min(response_order.length, (uint32_t) kTunnelPayloadHandoffBytes - 2);
        const uint8_t *bytes  = sbufGetRawPtr(buf);
        char           prefix[16];
        const size_t   n = snprintf(prefix, sizeof(prefix), "%x\r\n", (unsigned) length);
        twfRequire(length && tunnelStreamBufferFits(buf) && sbufGetLength(buf) == n + length + 2 &&
                       memcmp(bytes, prefix, n) == 0 && bytes[n] == 'D' &&
                       memcmp(bytes + n + length - 1, "D\r\n", 3) == 0,
                   "large response changed chunk framing or body");
        response_order.length -= length;
    }
    lineReuseBuffer(line, buf);
    if (write != response_order.inject_on)
        return;
    sbuf_t *next = httpTestChargedBuffer(httpTestAvailableCharge(line));
    sbufSetLength(next, response_order.length);
    memorySet(sbufGetMutablePtr(next), 'D', response_order.length);
    tunnelDownstreamPayload(prev->next, line, next);
    twfRequire(lineCanStartWork(line, prev->next) && response_order.writes == write,
               "ready response ran or was refused during an earlier handoff");
}

static input_result_t checkResponseOrder(tunnel_t *prev, line_t *line, input_t *input)
{
    recordResponse(prev, line, inputTake(input));
    return kInputReady;
}

static void caseQueuedResponse(void)
{
    for (unsigned write = 1; write <= 2; ++write)
    {
        twfSetCase("HttpServer finishes older responses before a large queued response");
        httpserver_chunked_fixture_t fixture;
        fixtureSetup(&fixture);
        tunnelHoldDownstreamInput(fixture.http, fixture.line);
        httpserver_lstate_t *ls                                             = lineGetState(fixture.line, fixture.http);
        ((httpserver_tstate_t *) tunnelGetState(fixture.http))->status_code = 200;
        fixture.prev->fnPayloadD                                            = checkResponseOrder;
        response_order.inject_on                                            = write;
        response_order.writes                                               = 0;
        response_order.length                                               = kHttpServerPendingBytes - 2;
        for (char body = 'A'; body <= 'C'; ++body)
        {
            tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, 1, body));
        }
        tunnelReleaseDownstreamInput(fixture.http, fixture.line);
        httpTestSettle(fixture.env.loop);
        twfRequire(response_order.writes == 7 && ! response_order.length, "response drain missed a handoff");
        twfRequire(lineIsAlive(fixture.line) && ! fixture.trace.prev_finish && ! fixture.trace.next_finish,
                   "ready response was charged against the startup queue");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
        fixtureTeardown(&fixture);
    }
}

static input_result_t checkWireResponse(tunnel_t *prev, line_t *wire, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    if (! response_order.length)
    {
        twfRequire(sbufGetLength(buf) == 5 && memoryEqual(sbufGetRawPtr(buf), "0\r\n\r\n", 5),
                   "unexpected HTTP/1 terminal bytes");
        lineReuseBuffer(wire, buf);
        return kInputReady;
    }
    recordResponse(prev, wire, buf);
    if (response_order.length == 0)
        tunnelHoldPressure(prev, wire, false);
    return kInputReady;
}

static void fixtureOpenWire(httpserver_chunked_fixture_t *fixture, bool websocket)
{
    fixtureSetupOwnedWire(fixture);
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->version_mode        = kHttpVersionModeBoth;
    ts->websocket_enabled   = websocket;
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    httpserver_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    twfRequire(! ls->service_started, "service started before a valid HTTP request");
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
    tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    tunnelDownstreamPayload(fixture.http, fixture.line, buf);
    httpTestSettle(fixture.env.loop);
    twfRequire(lineCanStartWork(fixture.line, fixture.http) && response_order.writes == 4 &&
                   tunnelPayloadPending(fixture.line, false),
               "blocked wire lost a ready response");
    twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "blocked wire missed source pressure");
    if (finish)
    {
        tunnelCloseFrom(fixture.next, fixture.line);
        twfRequire(lineIsAlive(fixture.line) && lineHasCloseDeadline(fixture.line) && response_order.writes == 4,
                   "service Finish overtook a blocked HTTP/1 response");
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
        httpTestSettle(fixture.env.loop);
        twfRequire(! lineIsAlive(fixture.line) && ! response_order.length && fixture.trace.prev_finish == 1,
                   "service Finish lost a blocked HTTP/1 response");
    }
    else
    {
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
        httpTestSettle(fixture.env.loop);
        twfRequire(response_order.writes == 9 && response_order.length == 0, "wire lost a chunk");
        twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false),
                   "last-write Pause escaped the local output hold");
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
        twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false),
                   "transport Resume did not release service");
        fixture.retired = false;
    }
    fixtureTeardown(&fixture);
}

static void caseBlockedWireLeaves(bool queued)
{
    twfSetCase("HttpServer releases the service when a held wire leaves during an upload");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    tunnelPrevDownstreamPayload(fixture.next, fixture.line, pendingBuffer(fixture.line, 1, 1, 'A'));
    twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "blocked response did not pause the service");

    /* A service with a full reply queue needs capacity to take more input.
     * Finish can wait behind a queued terminator or enter with a held cursor. */
    tunnelHoldUpstreamInput(fixture.next, fixture.line);
    fixtureFeed(&fixture, queued ? "1\r\nx\r\n" : "1\r\nx\r\n0\r\n\r\n");
    if (queued)
        fixtureFeed(&fixture, "0\r\n\r\n");
    twfRequire(tunnelReceiverPayloadPending(fixture.http, fixture.line, true) == queued &&
                   tunnelRetryPending(fixture.http, fixture.line, false),
               "request did not park behind the service with a blocked response");
    tunnelCloseFrom(fixture.prev, fixture.line);
    httpTestSettle(fixture.env.loop);
    twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false), "wire loss did not unblock service");
    tunnelReleaseUpstreamInput(fixture.next, fixture.line);
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(fixture.trace.seq, "PF", "wire loss stranded an accepted request or reordered Finish");
    twfRequire(! lineIsAlive(fixture.line) && ! fixture.line->aborting && fixture.trace.next_payload_bytes == 1,
               "closed wire prevented an orderly upload");
    fixture.retired = true;
    fixtureTeardown(&fixture);
}

static void caseBlockedWebSocketResponse(uint32_t size, bool padded, unsigned handoffs)
{
    twfSetCase("a large WebSocket response waits for an idle wire and stays one frame");
    httpserver_chunked_fixture_t fixture;
    fixtureOpenWire(&fixture, true);
    uint8_t header[10] = {0x82, 127};
    PUT_BE64(header + 2, (uint64_t) size);
    sbuf_t *body = bufferpoolGetBestFit(fixture.env.pool, size, padded ? kHttpServerRequiredPaddingLeft : 0);
    twfRequire((sbufGetHeadroom(body) >= sizeof(header)) == padded, "unexpected WebSocket header space");
    memorySet(sbufAppendSpaceInPlace(body, size), 'W', size);
    fixture.trace.capture_capacity = size + sizeof(header);
    fixture.trace.capture          = memoryAllocateZero(fixture.trace.capture_capacity);
    tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    tunnelDownstreamPayload(fixture.http, fixture.line, body);
    httpTestSettle(fixture.env.loop);
    twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "a blocked wire did not hold the service");
    twfRequire(tunnelReceiverPayloadPending(fixture.prev, fixture.line, false), "a blocked wire lost its large frame");
    tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    httpTestSettle(fixture.env.loop);
    twfRequire(! tunnelConsumerPaused(fixture.next, fixture.line, false), "wire release did not unblock service");
    twfRequireEqualU32(fixture.trace.prev_payload, handoffs, "unexpected number of WebSocket handoffs before Resume");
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

static input_result_t pauseDuringResponse(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, line, buf);
    if (twfTrace(prev)->prev_payload == 1)
        tunnelDownstreamPayload(prev->next, line, pendingBuffer(line, 1, 1, 'B'));
    if (twfTrace(prev)->prev_payload == finish_on_write)
        tunnelHoldPressure(prev, line, false);
    return kInputReady;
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
    fixtureFeed(&fixture, request);
    if (queued)
        tunnelHoldDownstreamInput(fixture.prev, fixture.line);
    const unsigned length = during_body ? 16373 : 1;
    tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, length, length, 'A'));
    if (queued)
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "replay prematurely released the service");
    tunnelCloseFrom(fixture.next, fixture.line);
    if (lineCanStartWork(fixture.line, fixture.prev))
        tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
    httpTestSettle(fixture.env.loop);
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
    /* Finish must follow every accepted reply, including a queued B. */
    twfRequireEqualText(body, "1\r\nA\r\n1\r\nB\r\n0\r\n\r\n", "Finish lost a ready response or sent blocked data");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "response did not finish exactly once");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "response reflected Finish toward its sender");
    fixtureTeardown(&fixture);
    cJSON_Delete(headers);
}

static input_result_t closeDuringUpgrade(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, line, buf);
    tunnelCloseFrom(prev, line);
    return kInputReady;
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
    ((httpserver_tstate_t *) tunnelGetState(fixture.http))->websocket_enabled = true;
    finish_on_write                                                           = 1;
    tunnelUpstreamInit(fixture.http, fixture.line);
    fixtureFeed(&fixture,
                "GET / HTTP/1.1\r\nHost: unit.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    if (! wire_closes)
    {
        twfRequire(tunnelConsumerPaused(fixture.next, fixture.line, false), "upgrade lost the service hold");
        tunnelCloseFrom(fixture.next, fixture.line);
        if (lineCanStartWork(fixture.line, fixture.prev))
            tunnelReleaseDownstreamInput(fixture.prev, fixture.line);
        httpTestSettle(fixture.env.loop);
    }
    const uint8_t expected[] = {0x82, 1, 'B', 0x88, 0};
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

static input_result_t pendingDrainSink(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t              *buf    = inputTake(input);
    tunnel_t            *http   = prev->next;
    httpserver_lstate_t *ls     = lineGetState(line, http);
    bool                 body_a = sbufGetLength(buf) == 6 && memcmp(sbufGetRawPtr(buf), "1\r\nA\r\n", 6) == 0;
    twfRecordPrevPayload(prev, line, buf);
    if (! pending_header_seen)
    {
        pending_header_seen = true;
        twfRequire(tunnelReceiverPayloadPending(http, line, false), "the second body escaped the replay gate");
        bufferbudgetAssertEmpty(&ls->pending_down_budget);
        if (pending_drain_mode == 1)
        {
            sbuf_t *excess = httpTestChargedBuffer(kLinePayloadLimit);
            sbufSetLength(excess, 1);
            sbufWrite(excess, "X", 1);
            tunnelDownstreamPayload(http, line, excess);
            return kInputReady;
        }
        if (pending_drain_mode == 2)
        {
            tunnelCloseFrom(prev, line);
            return kInputReady;
        }
        tunnelDownstreamPayload(http, line, pendingBuffer(line, 1, 1, 'C'));
    }
    else if (body_a && ! pending_body_seen)
    {
        pending_body_seen = true;
        twfRequire(tunnelReceiverPayloadPending(http, line, false), "a newer body overtook the suffix");
        if (pending_drain_mode == 3)
        {
            tunnelCloseFrom(prev, line);
            return kInputReady;
        }
        tunnelDownstreamPayload(http, line, pendingBuffer(line, 1, 1, 'D'));
    }
    return kInputReady;
}

static void casePendingDrainReentry(unsigned mode)
{
    twfSetCase("HttpServer response drain preserves FIFO, bounds and callback lifetime");
    httpserver_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    fixtureFeed(&fixture, "0\r\n\r\n");
    tunnelHoldDownstreamInput(fixture.http, fixture.line);
    uint8_t wire[1024]             = {0};
    fixture.trace.capture          = wire;
    fixture.trace.capture_capacity = sizeof(wire) - 1;
    httpserver_lstate_t *ls        = lineGetState(fixture.line, fixture.http);
    httpserver_tstate_t *ts        = tunnelGetState(fixture.http);
    ts->status_code                = 200;
    for (char value = 'A'; value <= 'B'; ++value)
        tunnelDownstreamPayload(fixture.http, fixture.line, pendingBuffer(fixture.line, 1, 1, value));
    twfRequire(fixture.trace.prev_payload == 0, "queued payload bypassed request readiness");
    fixture.prev->fnPayloadD = pendingDrainSink;
    pending_drain_mode       = mode;
    pending_header_seen = pending_body_seen = false;
    tunnelReleaseDownstreamInput(fixture.http, fixture.line);
    httpTestSettle(fixture.env.loop);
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
        twfRequireEqualU32(fixture.trace.next_finish, mode == 1 ? 0 : 1, "closing header callback did not finish next");
        twfRequireEqualU32(fixture.trace.prev_finish, 0, "closing header callback reflected Finish");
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
        caseWebSocketSubprotocol(http2 != 0);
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
    for (unsigned split = 0; split < 2; ++split)
    {
        caseChunkHandoff(split, 0, kTunnelStreamHandoffCharge);
        caseChunkHandoff(split, 1, kTunnelStreamHandoffCharge);
        caseChunkHandoff(split, 0, kTunnelStreamHandoffCharge + kSbufAllocationAlignment);
    }
    caseDirectResponseReentry();
    caseQueuedResponse();
    caseBlockedWireResponse(false);
    caseBlockedWireResponse(true);
    caseBlockedWireLeaves(true);
    caseBlockedWireLeaves(false);
    caseBlockedWebSocketResponse(4U << 20, false, 5);
    caseBlockedWebSocketResponse(1U << 20, true, 1);
    caseBlockedWebSocketResponse((1U << 20) + 1, true, 2);
    caseBlockedWebSocketResponse(1U << 20, false, 2);
    for (unsigned mode = 0; mode < 4; ++mode)
        casePendingDrainReentry(mode);
    for (unsigned ws = 0; ws < 2; ++ws)
        for (unsigned overflow = 0; overflow < 2; ++overflow)
            caseWaitingResponseLimit(ws, overflow);
    caseEmptyResponsePayloadDoesNotTerminate(false);
    caseEmptyResponsePayloadDoesNotTerminate(true);
    for (unsigned stop = 0; stop < 4; ++stop)
        caseCustomUpgrade(stop);
    for (unsigned mode = 0; mode < 3; ++mode)
        caseHeaderLimitExcludesDeliveredBody(mode);
    caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes();
    caseDeclinedBodylessUpgrade();
    caseBodylessRequestStaysOpenForResponse();
    networkloggerDestroy();
    return 0;
}
