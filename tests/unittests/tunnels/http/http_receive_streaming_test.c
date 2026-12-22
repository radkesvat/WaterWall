/*
 * Actual HttpClient/HttpServer receive callbacks: very large declared HTTP chunks
 * and WebSocket frames stream progressively, including coalesced deliveries,
 * masking offsets, nested input, callback-driven Finish, bounded metadata
 * and charge limits across turns. A single HTTP/2 DATA frame can also
 * decode to many small buffers that need pacing within one receive slice.
 * The fixture owns the normal line; the HTTP middle node borrows it.
 * CTest: waterwall.httpclient_receive_streaming_unit,
 *        waterwall.httpserver_receive_streaming_unit
 */
#ifdef TEST_HTTP_CLIENT
#include "HttpClient/structure.h"
#include "wfrand.h"
static const bool           kWireOutputUpstream = true;
typedef httpclient_tstate_t http_tstate_t;
typedef httpclient_lstate_t http_lstate_t;
#define httpInitialize httpclientLinestateInitialize
#define httpReceive    tunnelDownstreamPayload
#define kRuntimeHttp1  kHttpClientRuntimeHttp1
#define kBodyChunked   kHttpClientH1BodyChunked
#else
#include "HttpServer/structure.h"
static const bool           kWireOutputUpstream = false;
typedef httpserver_tstate_t http_tstate_t;
typedef httpserver_lstate_t http_lstate_t;
#define httpInitialize httpserverLinestateInitialize
#define httpReceive    tunnelUpstreamPayload
#define kRuntimeHttp1  kHttpServerRuntimeHttp1
#define kBodyChunked   kHttpServerH1BodyChunked
#endif

#include "HttpCommon/output.h"
#include "HttpCommon/receive.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "http_receive_ledger.h"
#ifndef TEST_HTTP_CLIENT
#include "httpserver_request_framing_cases.h"
#endif

enum
{
    kBodyBytes     = 4U * 1024U * 1024U,
    kDeclaredBytes = 1024U * 1024U * 1024U,
    kNestedBytes   = kTunnelPayloadHandoffBytes + 1,
    kOuterBytes    = 32771
};

typedef struct receive_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *http;
    tunnel_t        *next;
    line_t          *line;
    line_t          *owner_line;
    master_pool_t   *context_master;
    generic_pool_t  *contexts;
    uint32_t         delivered;
    uint32_t         calls;
    uint32_t         depth;
    uint32_t         max_depth;
    bool             websocket;
    bool             inject;
    bool             close;
} receive_fixture_t;

static receive_fixture_t f;
#ifndef TEST_HTTP_CLIENT
static const uint8_t mask[4] = {0xa7, 0x31, 0xd2, 0x5c};
#endif

static http_lstate_t *state(void)
{
    return lineGetState(f.line, f.http);
}

static uint8_t pattern(uint32_t offset)
{
    return (uint8_t) ((offset * 13U + 7U) % 251U);
}

static sbuf_t *allocateInput(uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, length, 0);
    sbufSetLength(buf, length);
    return buf;
}

static void receiveBytes(const void *bytes, uint32_t length)
{
    sbuf_t *buf = allocateInput(length);
    memoryCopy(sbufGetMutablePtr(buf), bytes, length);
    httpReceive(f.http, f.line, buf);
}

static void receivePattern(uint32_t offset, uint32_t length)
{
    sbuf_t  *buf   = allocateInput(length);
    uint8_t *bytes = sbufGetMutablePtr(buf);
    for (uint32_t i = 0; i < length; ++i)
    {
        bytes[i] = pattern(offset + i);
#ifndef TEST_HTTP_CLIENT
        if (f.websocket)
            bytes[i] ^= mask[(offset + i) & 3U];
#endif
    }
    httpReceive(f.http, f.line, buf);
}

static void discardWire(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(line, buf);
}

static void receiveBody(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    ++f.depth;
    f.max_depth = max(f.max_depth, f.depth);
    ++f.calls;
    const uint32_t length = sbufGetLength(buf);
    const uint8_t *bytes  = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == pattern(f.delivered + i), "decoded body bytes or FIFO order changed");
    f.delivered += length;
    lineReuseBuffer(line, buf);
    if (f.inject)
    {
        f.inject = false;
        /* A later delivery waits in the worker FIFO, outside the receive
         * queue budget. The original handler keeps its entire suffix. */
        receivePattern(kOuterBytes, kNestedBytes);
        twfRequire(f.calls == 1 && lineCanStartWork(f.line, f.http), "busy reader ran or refused new input");
    }
    if (f.close)
    {
        f.close = false;
        tunnelCloseFrom(t, line, NULL);
    }
    --f.depth;
}

static void parserInit(tunnel_t *http, line_t *line)
{
    httpInitialize(lineGetState(line, http), http, line);
    tunnelNextUpstreamInit(http, line);
}

static void setupBase(uint32_t large, uint32_t small)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetupWithSmallBuffers(&f.env, large, small, 0);
    f.prev = twfCreatePrevTunnel(&f.trace);
    f.http = tunnelCreate(NULL, sizeof(http_tstate_t), sizeof(http_lstate_t));
    f.next = twfCreateNextTunnel(&f.trace);
    twfRequire(f.http != NULL, "HTTP fixture tunnel allocation failed");
    tunnelBind(f.prev, f.http);
    tunnelBind(f.http, f.next);
    discard httpTestChain(f.http);
    f.owner_line = httpTestLine(f.prev);
    f.line       = f.owner_line;
#ifdef TEST_HTTP_CLIENT
    f.prev->fnPayloadD = receiveBody;
    f.next->fnPayloadU = discardWire;
    f.http->fnPayloadD = httpclientTunnelDownstreamPayload;
    f.http->fnFinishD  = httpclientTunnelDownstreamFinish;
    f.http->fnFinishU  = httpclientTunnelUpstreamFinish;
#else
    f.next->fnPayloadU = receiveBody;
    f.prev->fnPayloadD = discardWire;
    f.http->fnPayloadU = httpserverTunnelUpstreamPayload;
    f.http->fnFinishU  = httpserverTunnelUpstreamFinish;
    f.http->fnFinishD  = httpserverTunnelDownstreamFinish;
#endif
    ((http_tstate_t *) tunnelGetState(f.http))->h2_limits = (h2_limits_t) {kH2DataDefaultLimit, 1048576, 1048576};
}

static void setup(bool websocket)
{
    setupBase(4096, kTwfDefaultSmallBufferSize);
    f.http->fnInitU = parserInit;
    tunnelNextUpstreamInit(f.prev, f.line);
    memoryZero(&f.trace, sizeof(f.trace));
    state()->runtime_proto                                        = kRuntimeHttp1;
    state()->h1_headers_parsed                                    = true;
    state()->h1_body_mode                                         = kBodyChunked;
    state()->websocket_active                                     = websocket;
    ((http_tstate_t *) tunnelGetState(f.http))->websocket_enabled = websocket;
    f.websocket                                                   = websocket;
}

static void teardown(void)
{
    http_tstate_t *ts = tunnelGetState(f.http);
    if (lineCanStartWork(f.owner_line, f.prev))
        tunnelCloseFrom(f.prev, f.owner_line, NULL);
#ifdef TEST_HTTP_CLIENT
    if (ts->workers)
    {
        httpclientTunnelOnWorkerStop(f.http, 0, wwLifecycleStartupRollback());
        memoryFree(ts->workers);
    }
#else
    if (ts->split_workers)
    {
        httpserverSplitWorkerStop(f.http, 0, wwLifecycleStartupRollback());
        httpserverSplitDestroyWorkers(ts);
    }
#endif
    httpTestSettle(f.env.loop);
    if (f.line != f.owner_line)
        twfReleaseObservedLine(f.line);
    twfReleaseObservedLine(f.owner_line);
    twfRequireNoLeakedBuffers();
    if (ts->cbs != NULL)
        nghttp2_session_callbacks_del(ts->cbs);
    memoryFree(ts->h2_headers.fields);
    twfChainDestroy(f.http->chain);
    tunnelDestroy(f.prev);
    tunnelDestroy(f.http);
    tunnelDestroy(f.next);
    if (f.contexts)
    {
        GSTATE.shortcut_context_pools = NULL;
        genericpoolDestroy(f.contexts);
        masterpoolMakeEmpty(f.context_master);
        masterpoolDestroy(f.context_master);
    }
    twfWorkerEnvTeardown(&f.env);
}

#ifndef TEST_HTTP_CLIENT
static void setupRequest(void)
{
    setup(false);
    state()->h1_headers_parsed                              = false;
    state()->h1_body_mode                                   = kHttpServerH1BodyNone;
    ((http_tstate_t *) tunnelGetState(f.http))->status_code = 200;
}

static void caseRequestFraming(const char *wire, size_t length, size_t split, request_result_t result)
{
    twfSetCase("HTTP single validates all framing fields before body delivery or upgrade");
    setupRequest();
    http_tstate_t *ts        = tunnelGetState(f.http);
    ts->version_mode         = kHttpVersionModeBoth;
    ts->enable_upgrade       = true;
    ts->upgrade_protocol     = (char *) "fixture";
    uint8_t bytes[128]       = {0};
    f.trace.capture          = bytes;
    f.trace.capture_capacity = sizeof(bytes);
    f.next->fnPayloadU       = twfNextPayload;
    f.prev->fnPayloadD       = twfPrevPayload;
    if (split != 0)
    {
        receiveBytes(wire, split);
        twfRequire(f.trace.len == 0 && ! state()->h1_headers_parsed, "HTTP acted on an incomplete header");
    }
    receiveBytes(wire + split, length - split);
    if (result == kRejectRequest)
    {
        twfRequire(f.trace.next_payload == 0 && f.trace.prev_finish == 1 && f.trace.next_finish == 1,
                   "invalid request framing did not close both sides before delivering body bytes");
        twfRequire(f.trace.prev_payload == 1 && stringStartsWith((const char *) bytes, "HTTP/1.1 400 "),
                   "invalid request framing did not return a single Bad Request response");
        twfRequireLineStateZeroed(f.line, f.http, "HTTP retained rejected request state");
    }
    else
    {
        twfRequire(f.trace.prev_finish == 0 && f.trace.next_finish == 0, "valid request framing closed the line");
        if (result == kMaxLengthRequest)
            twfRequire(! state()->h1_request_finished && state()->h1_body_remaining == INT64_MAX - 2,
                       "maximum length was narrowed or completed early");
        else
            twfRequire(state()->h1_request_finished, "valid request body did not finish normally");
        twfRequire(result == kEmptyRequest
                       ? f.trace.next_payload == 0
                       : f.trace.next_payload == 1 && f.trace.capture_len == 2 && bytes[0] == 0 && bytes[1] == 0xff,
                   "HTTP changed or duplicated the binary request body");
    }
    teardown();
}

static void startRequest(void)
{
    static const char start[] = "POST / HTTP/1.1\r\nHost: unit.test\r\n";
    setupRequest();
    receiveBytes(start, sizeof(start) - 1);
}

static void caseHeaderBytes(void)
{
    static const char fields[]       = "X-Empty:\r\nX-Note: \t\r\nContent-Length: 2\r\n\r\n\0\xff";
    static const char nul_value[]    = "X-Note: a\0b\r\nContent-Length: 0\r\n\r\n";
    static const char nul_name[]     = "X-\0Note: a\r\n\r\n";
    static const char empty_name[]   = ": a\r\n\r\n";
    static const char invalid_name[] = "X-Note : a\r\n\r\n";
    static const char bare_lf[]      = "X-Note: a\nb\r\n\r\n";
    static const char bare_cr[]      = "X-Note: a\rb\r\n\r\n";
    static const struct
    {
        const char *bytes;
        size_t      length;
    } invalid[] = {
        {nul_value, sizeof(nul_value) - 1},
        {nul_name, sizeof(nul_name) - 1},
        {empty_name, sizeof(empty_name) - 1},
        {invalid_name, sizeof(invalid_name) - 1},
        {bare_lf, sizeof(bare_lf) - 1},
        {bare_cr, sizeof(bare_cr) - 1},
    };

    twfSetCase("HTTP preserves empty fields and binary data after the header");
    startRequest();
    uint8_t captured[2];
    f.trace.capture          = captured;
    f.trace.capture_capacity = sizeof(captured);
    f.next->fnPayloadU       = twfNextPayload;
    receiveBytes(fields, sizeof(fields) - 1);
    twfRequire(lineIsAlive(f.line) && f.trace.capture_len == 2 && captured[0] == 0 && captured[1] == 0xff,
               "an empty field hid Content-Length or binary body bytes changed");
    twfRequire(state()->h1_body_remaining == 0, "HTTP did not consume the declared body");
    twfRequire(state()->h1_request_finished, "HTTP ignored the length field after an empty request field");
    teardown();

    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        twfSetCase("HTTP rejects malformed fields before delivering any body");
        startRequest();
        f.prev->fnPayloadD = twfPrevPayload;
        const size_t split = invalid[i].length - 1;
        receiveBytes(invalid[i].bytes, split);
        if (f.trace.prev_finish == 0)
            receiveBytes(invalid[i].bytes + split, 1);
        twfRequire(f.trace.prev_finish == 1 && f.trace.next_finish == 1, "HTTP accepted a malformed header");
        twfRequire(f.calls == 0 && f.trace.prev_payload == 0, "HTTP sent a body or response for a malformed header");
        twfRequireLineStateZeroed(f.line, f.http, "HTTP retained rejected header state");
        teardown();
    }
}
#endif

static uint32_t frameHeader(uint8_t *header, uint64_t length, uint8_t opcode)
{
    header[0] = 0x80U | opcode;
    header[1] = 127;
    for (unsigned i = 0; i < 8; ++i)
        header[2 + i] = (uint8_t) (length >> (56 - 8 * i));
#ifdef TEST_HTTP_CLIENT
    return 10;
#else
    header[1] |= 0x80;
    memoryCopy(header + 10, mask, sizeof(mask));
    return 14;
#endif
}

static void startBody(void)
{
    if (! f.websocket)
    {
        receiveBytes("40000000\r\n", 10);
        return;
    }
    uint8_t  header[14];
    uint32_t length = frameHeader(header, kDeclaredBytes, 2);
    /* Exercise a header that arrives one byte at a time. */
    for (uint32_t i = 0; i < length; ++i)
        receiveBytes(header + i, 1);
}

static void requireBounded(void)
{
    twfRequire(state()->tunnel == f.http, "valid receive input closed the HTTP state");
    twfRequire(bufferstreamGetLength(&state()->in_stream) <= kHttpReceiveStreamBytes,
               "HTTP retained too many undecoded bytes");
    twfRequire(bufferstreamGetCharge(&state()->in_stream) <= kHttpReceiveStreamCharge,
               "HTTP retained too much input allocation charge");
}

static void caseLargeBody(bool websocket, bool coalesced)
{
    twfSetCase(websocket ? "HTTP WebSocket streams a 1 GiB declared frame" : "HTTP streams a 1 GiB declared chunk");
    setup(websocket);
    startBody();
    uint32_t offset = 0;
    while (offset < kBodyBytes)
    {
        uint32_t length = min(kBodyBytes - offset, coalesced ? kBodyBytes : 16381U);
        receivePattern(offset, length);
        offset += length;
        twfRequireEqualU32(f.delivered, offset, "HTTP waited for a complete peer-declared body");
        requireBounded();
    }
    twfRequire(f.calls > 1, "large body was not delivered in bounded pieces");
    teardown();
}

static void caseNestedBody(bool websocket, bool close)
{
    twfSetCase(close ? "HTTP receive stops after Finish inside output" : "HTTP nested receive preserves outer FIFO");
    setup(websocket);
    startBody();
    f.inject = true;
    f.close  = close;
    receivePattern(0, kOuterBytes);
    twfRequireEqualU32(f.max_depth, 1, "nested input recursively entered the body callback");
    if (close)
    {
        twfRequireEqualU32(f.calls, 1, "HTTP delivered output after callback-driven Finish");
        twfRequireLineStateZeroed(f.line, f.http, "callback-driven Finish retained receive input");
    }
    else
    {
        twfRequireEqualU32(f.delivered, kOuterBytes + kNestedBytes, "nested HTTP body input was lost");
        requireBounded();
    }
    teardown();
}

static void caseMetadataLimit(bool trailer, bool overflow, bool terminated)
{
    twfSetCase(trailer ? "HTTP chunk trailers have an aggregate bound" : "HTTP chunk size lines have a bound");
    setup(false);
    if (trailer)
        receiveBytes("0\r\n", 3);
    const uint32_t limit  = trailer ? 16384U : 1024U;
    const uint32_t length = limit + (overflow ? 1U : 0U);
    sbuf_t        *buf    = allocateInput(length);
    memorySet(sbufGetMutablePtr(buf), trailer ? 'x' : ' ', length);
    if (trailer)
    {
        sbufGetMutablePtr(buf)[0] = 'X';
        sbufGetMutablePtr(buf)[1] = ':';
    }
    else
    {
        sbufGetMutablePtr(buf)[0] = '1';
        sbufGetMutablePtr(buf)[1] = ';';
    }
    if (terminated)
    {
        sbufGetMutablePtr(buf)[length - 2] = '\r';
        sbufGetMutablePtr(buf)[length - 1] = '\n';
        if (trailer)
        {
            sbufGetMutablePtr(buf)[length - 4] = '\r';
            sbufGetMutablePtr(buf)[length - 3] = '\n';
        }
    }
    httpReceive(f.http, f.line, buf);
    if (overflow || ! terminated)
        twfRequireLineStateZeroed(f.line, f.http, "oversized HTTP chunk metadata remained admitted");
    else
        requireBounded();
    teardown();
}

static void caseInvalidWebSocketHeader(void)
{
    twfSetCase("HTTP rejects oversized WebSocket control frames before body arrival");
    setup(true);
    uint8_t  header[14];
    uint32_t length = frameHeader(header, kDeclaredBytes, 9);
    receiveBytes(header, length);
    twfRequireLineStateZeroed(f.line, f.http, "invalid WebSocket declaration waited for body bytes");
    teardown();
}

static void caseSmallRetainedTail(bool websocket)
{
    twfSetCase("HTTP compacts a small incomplete header from a large input allocation");
    setup(websocket);
    sbuf_t *input               = allocateInput(kBodyBytes);
    sbufGetMutablePtr(input)[0] = websocket ? 0x82 : '4';
    sbufSetLength(input, 1);
    httpReceive(f.http, f.line, input);
    requireBounded();
    twfRequireEqualU32(f.delivered, 0, "HTTP forwarded incomplete metadata as a body");
    if (websocket)
    {
        uint8_t  header[14];
        uint32_t length = frameHeader(header, kDeclaredBytes, 2);
        receiveBytes(header + 1, length - 1);
    }
    else
        receiveBytes("0000000\r\n", 9);
    receivePattern(0, 1);
    twfRequireEqualU32(f.delivered, 1, "HTTP compaction lost the incomplete header prefix");
    teardown();
}

static void prepareHttp2(bool coalesced, bool websocket, uint32_t small)
{
    setupBase(coalesced ? LARGE_BUFFER_SIZE_RAM_HIGH : 4096, small);
    http_tstate_t *ts = tunnelGetState(f.http);
    ts->close_drain_timeout_ms = 30000;
    f.context_master           = masterpoolCreateWithCapacity(8);
    f.contexts = genericpoolCreateWithDefaultAllocatorAndCapacity(f.context_master, sizeof(context_t), 8);
    GSTATE.shortcut_context_pools = &f.contexts;
    twfRequire(nghttp2_session_callbacks_new(&ts->cbs) == 0, "HTTP/2 callbacks allocation failed");
#ifdef TEST_HTTP_CLIENT
    httpclientTransportInitializeHttp2Callbacks(ts->cbs);
    ts->method = (char *) "POST";
    ts->path   = (char *) "/";
    ts->scheme = (char *) "http";
    stringCopy(ts->authority, "unit.test");
    twfRequire(httpclientBuildHttp2Headers(ts), "HTTP/2 headers setup failed");
    ts->start_mode   = kHttpClientStartHttp2;
    ts->worker_count = 1;
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers));
    list_init(&ts->workers[0].split_closes);
    f.http->fnInitU = httpclientTunnelUpstreamInit;
    tunnelNextUpstreamInit(f.prev, f.owner_line);
    f.line = state()->carrier_line;
    twfRequire(f.line && f.line != f.owner_line, "client failed to publish independent carrier");
    lineRef(f.line);
    /* Empty SETTINGS, then HPACK's indexed :status 200 on the open stream. */
    const uint8_t response[] = {0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88};
    receiveBytes(response, sizeof(response));
    twfRequire(state()->h2_headers_received, "HTTP/2 response stream did not open");
#else
    httpserverTransportInitializeHttp2Callbacks(ts->cbs);
    ts->status_code = 200;
    twfRequire(httpserverBuildHttp2Headers(ts), "HTTP/2 headers setup failed");
    ts->version_mode = kHttpVersionModeHttp2;
    httpserverSplitInitWorkers(ts);
    f.http->fnInitU = httpserverTunnelUpstreamInit;
    tunnelNextUpstreamInit(f.prev, f.owner_line);
    twfRequire(state()->service_line && state()->service_line != f.line,
               "server failed to publish independent service");
    nghttp2_session_callbacks *callbacks = NULL;
    nghttp2_session           *peer      = NULL;
    twfRequire(nghttp2_session_callbacks_new(&callbacks) == 0, "HTTP/2 peer callbacks allocation failed");
    twfRequire(nghttp2_session_client_new(&peer, callbacks, NULL) == 0, "HTTP/2 peer creation failed");
    nghttp2_session_callbacks_del(callbacks);
    twfRequire(nghttp2_submit_settings(peer, NGHTTP2_FLAG_NONE, NULL, 0) == 0, "HTTP/2 peer SETTINGS failed");
    nghttp2_nv headers[] = {
        {(uint8_t *) ":method", (uint8_t *) "POST", 7, 4, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":scheme", (uint8_t *) "http", 7, 4, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":path", (uint8_t *) "/", 5, 1, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *) ":authority", (uint8_t *) "unit.test", 10, 9, NGHTTP2_NV_FLAG_NONE},
    };
    twfRequire(nghttp2_submit_headers(peer, NGHTTP2_FLAG_END_HEADERS, -1, NULL, headers, ARRAY_SIZE(headers), NULL) ==
                   1,
               "HTTP/2 peer request submission failed");
    for (;;)
    {
        const uint8_t *wire   = NULL;
        nghttp2_ssize  length = nghttp2_session_mem_send2(peer, &wire);
        twfRequire(length >= 0, "HTTP/2 peer serialization failed");
        if (length == 0)
            break;
        receiveBytes(wire, (uint32_t) length);
    }
    nghttp2_session_del(peer);
    twfRequire(state()->h2_stream_id == 1 && ! state()->h2_request_rejected, "HTTP/2 request stream did not open");
#endif
    /* The handshake itself has independent integration coverage. Establish its
     * accepted state here to exercise the actual nghttp2 DATA receive callback. */
    ts->websocket_enabled     = websocket;
    state()->websocket_active = websocket;
    f.websocket               = websocket;
    twfRequire(nghttp2_session_set_local_window_size(state()->session, 0, 0, 8 * 1024 * 1024) == 0,
               "HTTP/2 connection receive window setup failed");
    twfRequire(nghttp2_session_set_local_window_size(state()->session, 0, 1, 8 * 1024 * 1024) == 0,
               "HTTP/2 stream receive window setup failed");
}

static sbuf_t *http2DataInput(bool websocket, size_t charge)
{
    uint8_t        ws_header[14];
    uint32_t       ws_length      = websocket ? frameHeader(ws_header, kDeclaredBytes, 2) : 0;
    const uint32_t payload_length = ws_length + kBodyBytes;
    const uint32_t frames         = (payload_length + 16383U) / 16384U;
    const uint32_t wire_length    = payload_length + 9U * frames;
    sbuf_t        *input          = charge ? httpTestChargedBuffer(charge) : allocateInput(wire_length);
    if (charge)
        sbufSetLength(input, wire_length);
    uint8_t *wire     = sbufGetMutablePtr(input);
    uint32_t consumed = 0;
    uint32_t written  = 0;
    while (consumed < payload_length)
    {
        uint32_t length = min(16384U, payload_length - consumed);
        wire[written++] = (uint8_t) (length >> 16);
        wire[written++] = (uint8_t) (length >> 8);
        wire[written++] = (uint8_t) length;
        wire[written++] = NGHTTP2_DATA;
        wire[written++] = 0;
        memorySet(wire + written, 0, 3);
        written += 3;
        wire[written++] = 1;
        for (uint32_t i = 0; i < length; ++i)
        {
            uint32_t position = consumed + i;
            if (position < ws_length)
                wire[written++] = ws_header[position];
            else
            {
                uint32_t body_position = position - ws_length;
                uint8_t  byte          = pattern(body_position);
#ifndef TEST_HTTP_CLIENT
                if (websocket)
                    byte ^= mask[body_position & 3U];
#endif
                wire[written++] = byte;
            }
        }
        consumed += length;
    }
    twfRequireEqualU32(written, sbufGetLength(input), "HTTP/2 fixture wire length mismatch");
    return input;
}

static void caseHttp2CursorCharge(bool overflow)
{
    twfSetCase(overflow ? "HTTP/2 rejects an oversized receive cursor at the first yield"
                        : "HTTP/2 retains a receive cursor at the exact charge limit");
    prepareHttp2(true, false, kTwfDefaultSmallBufferSize);
    /* Supply the same valid DATA inline. Only the backing charge changes
     * when the parser needs to retain its unread suffix across turns. */
    const size_t charge = (8U << 20) + (overflow ? kSbufAllocationAlignment : 0);
#ifndef TEST_HTTP_CLIENT
    line_t *service = state()->service_line;
    if (overflow)
        lineRef(service);
#endif
    httpReceive(f.http, f.line, http2DataInput(false, charge));
    if (overflow)
    {
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "HTTP/2 companion close turn failed");
        httpTestSettle(f.env.loop);
        twfRequire(f.delivered > 0 && f.delivered <= kTunnelPayloadHandoffBytes && ! lineIsAlive(f.line) &&
                       ! lineIsAlive(f.owner_line) && f.trace.prev_finish == 1 && f.trace.next_finish == 1,
                   "oversized cursor bypassed the yield or failed to close both lines");
        twfRequireLineStateZeroed(f.line, f.http, "HTTP/2 cursor survived rejection");
#ifndef TEST_HTTP_CLIENT
        twfReleaseObservedLine(service);
#endif
    }
    else
    {
        twfRequire(lineCanStartWork(f.line, f.http) && state()->receive.held && state()->receive.active != NULL &&
                       sbufGetQueueCharge(state()->receive.active) == charge,
                   "HTTP/2 failed to retain the exact-limit cursor");
        httpTestSettle(f.env.loop);
        twfRequire(lineCanStartWork(f.line, f.http) && f.delivered == kBodyBytes && ! state()->receive.held &&
                       state()->receive.active == NULL,
                   "HTTP/2 failed to drain and release the exact-limit cursor");
        requireBounded();
    }
    teardown();
}

static void caseHttp2Data(bool websocket, bool coalesced, bool close, bool block)
{
    twfSetCase(websocket ? "HTTP/2 WebSocket streams a 1 GiB frame" : "HTTP/2 DATA spans multiple dispatch turns");
    prepareHttp2(coalesced, websocket, kTwfDefaultSmallBufferSize);
    f.close       = close;
    sbuf_t *input = http2DataInput(websocket, 0);
    if (coalesced)
        httpReceive(f.http, f.line, input);
    else
    {
        const uint8_t *wire    = sbufGetRawPtr(input);
        const uint32_t written = sbufGetLength(input);
        uint32_t       offset  = 0;
        if (block)
        {
#ifdef TEST_HTTP_CLIENT
            tunnelBlockDownstreamPayload(f.prev, f.owner_line);
#else
            tunnelBlockUpstreamPayload(f.next, state()->service_line);
#endif
        }
        while (offset < written)
        {
            uint32_t length = min(16393U, written - offset);
            receiveBytes(wire + offset, length);
            offset += length;
            requireBounded();
            if (block)
            {
                if (offset <= 2 * kTunnelPayloadHandoffBytes + 65536)
                    continue;
                twfRequire(! f.delivered && state()->receive.held && ! wloopDeferPending(&f.env.worker.dispatch.wake),
                           "blocked consumer was polled");
#ifdef TEST_HTTP_CLIENT
                tunnelUnblockDownstreamPayload(f.prev, f.owner_line);
#else
                tunnelUnblockUpstreamPayload(f.next, state()->service_line);
#endif
                httpTestSettle(f.env.loop);
                block = false;
            }
            twfRequire(f.delivered != 0, "HTTP/2 WebSocket waited for a complete body");
        }
        lineReuseBuffer(f.line, input);
    }
    httpTestSettle(f.env.loop);
    if (close)
    {
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "HTTP/2 close turn failed");
        httpTestSettle(f.env.loop);
        twfRequireEqualU32(f.calls, 1, "HTTP/2 continued output after reentrant Finish");
        twfRequireLineStateZeroed(f.line, f.http, "HTTP/2 retained state after reentrant Finish");
    }
    else
    {
        twfRequireEqualU32(f.delivered, kBodyBytes, "HTTP/2 body was truncated or retained");
        requireBounded();
    }
    teardown();
}

static uint32_t writeSmallMessages(uint8_t *wire, uint32_t messages)
{
    uint32_t length = HTTP2_FRAME_HDLEN;
    for (uint32_t i = 0; i < messages; ++i)
    {
        wire[length++] = 0x82;
#ifdef TEST_HTTP_CLIENT
        wire[length++] = 1;
        wire[length++] = pattern(i);
#else
        wire[length++] = 0x81;
        memoryCopy(wire + length, mask, sizeof(mask));
        length += sizeof(mask);
        wire[length++] = pattern(i) ^ mask[0];
#endif
    }
    return length;
}

#ifndef TEST_HTTP_CLIENT
static void checkWebSocketClose(tunnel_t *prev, line_t *wire, sbuf_t *buf)
{
    const uint8_t  reply[] = {0, 0, 4, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, 0x88, 2, 3, 0xe8};
    const uint8_t *frame   = sbufGetRawPtr(buf);
    twfRequire(sbufGetLength(buf) >= HTTP2_FRAME_HDLEN, "incomplete HTTP/2 wire frame");
    if (frame[3] == NGHTTP2_DATA)
    {
        twfRequire(sbufGetLength(buf) == sizeof(reply) && memoryEqual(frame, reply, sizeof(reply)),
                   "server lost the pending Close status or END_STREAM");
        ++twfTrace(prev)->prev_payload;
    }
    else
        twfRequire(frame[3] == NGHTTP2_WINDOW_UPDATE ||
                       (frame[3] == NGHTTP2_HEADERS && ! (frame[4] & NGHTTP2_FLAG_END_STREAM)),
                   "unexpected frame before WebSocket Close");
    lineReuseBuffer(wire, buf);
}

static void caseWebSocketCloseAfterYield(void)
{
    twfSetCase("HTTP/2 END_STREAM waits for a WebSocket Close behind a yielded body");
    prepareHttp2(true, true, SMALL_BUFFER_SIZE);
    enum
    {
        kMessages = 65
    };
    const uint8_t  close[] = {0x88, 0x82, 1, 2, 3, 4, 3 ^ 1, 0xe8 ^ 2};
    uint8_t        wire[HTTP2_FRAME_HDLEN + 7 * kMessages + sizeof(close)];
    const uint32_t offset = writeSmallMessages(wire, kMessages);
    memoryCopy(wire + offset, close, sizeof(close));
    const http2_frame_hd header = {
        .length = sizeof(wire) - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .flags = kHttP2FlagEndStream, .stream_id = 1};
    http2FrameHdPack(&header, wire);
    f.prev->fnPayloadD = checkWebSocketClose;
    receiveBytes(wire, sizeof(wire));
    httpTestSettle(f.env.loop);
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "service close failed");
    twfRequire(f.delivered == kMessages && f.trace.prev_payload == 1,
               "server lost data or missed the single Close reply");
    twfRequire(! lineIsAlive(f.line) && f.trace.prev_finish == 1 && f.trace.next_finish == 1,
               "peer Close did not settle the wire and service");
    teardown();
}
#endif

typedef enum
{
    kSingleRead,
    kSplitRead,
    kResumeRead,
    kCancelRead
} message_case_t;

static void caseSmallWebSocketMessages(message_case_t mode)
{
    const char *const names[] = {
        [kSingleRead] = "HTTP/2 WebSocket delivers small messages in one read",
        [kSplitRead]  = "HTTP/2 WebSocket delivers small messages across two reads",
        [kResumeRead] = "HTTP/2 WebSocket resumes small messages without new input",
        [kCancelRead] = "HTTP/2 wire loss releases a paused WebSocket receive",
    };
    twfSetCase(names[mode]);
    const bool paused = mode == kResumeRead || mode == kCancelRead;
    /* One DATA frame fits a receive slice, but its decoded bodies together
     * exceed the destination's queue charge with production small buffers. */
    prepareHttp2(true, true, SMALL_BUFFER_SIZE);
    enum
    {
        kMessages = 2048
    };
    uint8_t              wire[HTTP2_FRAME_HDLEN + 7 * kMessages];
    const uint32_t       length = writeSmallMessages(wire, kMessages);
    const http2_frame_hd header = {.length = length - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
    http2FrameHdPack(&header, wire);
#ifdef TEST_HTTP_CLIENT
    line_t *target    = state()->application_line;
    f.http->fnPauseU  = httpclientTunnelUpstreamPause;
    f.http->fnResumeU = httpclientTunnelUpstreamResume;
#else
    line_t *target    = state()->service_line;
    f.http->fnPauseD  = httpserverTunnelDownstreamPause;
    f.http->fnResumeD = httpserverTunnelDownstreamResume;
#endif
    lineRef(target);
    if (paused)
    {
#ifdef TEST_HTTP_CLIENT
        tunnelBlockDownstreamPayload(f.prev, target);
        tunnelNextUpstreamPause(f.prev, target);
#else
        tunnelBlockUpstreamPayload(f.next, target);
        tunnelPrevDownstreamPause(f.next, target);
#endif
    }
    uint32_t offset = 0;
    if (mode == kSplitRead)
    {
        offset = HTTP2_FRAME_HDLEN + (length - HTTP2_FRAME_HDLEN) / 2;
        receiveBytes(wire, offset);
        httpTestSettle(f.env.loop);
        twfRequireEqualU32(f.delivered, kMessages / 2, "HTTP/2 delayed the first half of the messages");
    }
    receiveBytes(wire + offset, length - offset);
    httpTestSettle(f.env.loop);
    if (paused)
    {
        twfRequire(! f.delivered && lineCanStartWork(target, f.http) && lineCanStartWork(f.line, f.http) &&
                       state()->receive.held && state()->receive.paused,
                   "HTTP/2 delivered to a blocked receiver or closed while paused");
        if (mode == kCancelRead)
        {
#ifdef TEST_HTTP_CLIENT
            tunnelCloseFrom(f.next, f.line, NULL);
#else
            tunnelCloseFrom(f.prev, f.line, NULL);
#endif
            twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "wire close failed");
            httpTestSettle(f.env.loop);
            twfRequire(! f.delivered && ! lineIsAlive(target) && ! lineIsAlive(f.line),
                       "wire loss retained a blocked reader or delivered canceled input");
            lineUnref(target);
            teardown();
            return;
        }
#ifdef TEST_HTTP_CLIENT
        tunnelUnblockDownstreamPayload(f.prev, target);
        tunnelNextUpstreamResume(f.prev, target);
#else
        tunnelUnblockUpstreamPayload(f.next, target);
        tunnelPrevDownstreamResume(f.next, target);
#endif
        httpTestSettle(f.env.loop);
    }
    twfRequireEqualU32(f.delivered, kMessages, "HTTP/2 lost or duplicated small WebSocket messages");
    twfRequire(lineCanStartWork(target, f.http) && lineCanStartWork(f.line, f.http) && ! f.trace.prev_finish &&
                   ! f.trace.next_finish,
               "HTTP/2 closed after delivering small messages");
    twfRequire(! state()->receive.held && ! state()->receive.paused && bufferstreamIsEmpty(&state()->in_stream),
               "HTTP/2 retained input or pressure after delivering small messages");
    requireBounded();
    lineUnref(target);
    teardown();
}

static void checkWireData(tunnel_t *t, line_t *wire, sbuf_t *buf)
{
    discard        t;
    const uint8_t *frame = sbufGetRawPtr(buf);
    twfRequire(wire == f.line && sbufGetLength(buf) >= 9, "incomplete HTTP/2 wire frame");
    if (frame[3] == NGHTTP2_DATA)
    {
        size_t length = ((size_t) frame[0] << 16) | ((size_t) frame[1] << 8) | frame[2];
        twfRequire(length + 9 == sbufGetLength(buf), "unexpected HTTP/2 body length");
        for (size_t i = 0; i < length; ++i)
            twfRequire(frame[9 + i] == pattern(f.delivered + i), "HTTP/2 output lost ordering");
        f.delivered += length;
    }
    lineReuseBuffer(wire, buf);
}

static void caseBlockedHttp2Output(bool finish)
{
    twfSetCase("a blocked HTTP/2 writer retains large DATA in its provider");
    prepareHttp2(true, false, kTwfDefaultSmallBufferSize);
    /* Supply 4 MiB of extra credit on the connection and stream. */
    const uint8_t credit[] = {0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 0, 0, 64, 0, 0,
                              0, 0, 4, NGHTTP2_WINDOW_UPDATE, 0, 0, 0, 0, 1, 0, 64, 0, 0};
    receiveBytes(credit, sizeof(credit));
    /* A blocked wire stops on its first handoff. Check the independent
     * limits for an idle wire before blocking that handoff. */
    twfRequire(! httpOutputShouldYield(f.line, kWireOutputUpstream, kTunnelPayloadHandoffBytes - 1, 63) &&
                   httpOutputShouldYield(f.line, kWireOutputUpstream, kTunnelPayloadHandoffBytes, 63) &&
                   httpOutputShouldYield(f.line, kWireOutputUpstream, 64 * 1024, 64),
               "HTTP output did not yield at the byte and span boundaries independently");
    sbuf_t *body = allocateInput(kBodyBytes);
    for (uint32_t i = 0; i < kBodyBytes; ++i)
        sbufGetMutablePtr(body)[i] = pattern(i);
#ifdef TEST_HTTP_CLIENT
    f.next->fnPayloadU = checkWireData;
    f.http->fnPayloadU = httpclientTunnelUpstreamPayload;
    tunnelBlockUpstreamPayload(f.next, f.line);
    tunnelNextUpstreamPayload(f.prev, f.owner_line, body);
#else
    f.prev->fnPayloadD = checkWireData;
    f.http->fnPayloadD = httpserverTunnelDownstreamPayload;
    tunnelBlockDownstreamPayload(f.prev, f.line);
    tunnelPrevDownstreamPayload(f.next, state()->service_line, body);
#endif
    twfRequire(httpOutputShouldYield(f.line, kWireOutputUpstream, 0, 0) &&
                   ! httpOutputShouldYield(f.line, ! kWireOutputUpstream, 0, 0),
               "parked wire output should hold only the sending direction");
    twfRequire(lineCanStartWork(f.line, f.http) && ! f.delivered &&
                   h2DataPendingBytes(&state()->h2_data) >= kBodyBytes - kTunnelPayloadHandoffBytes &&
                   ! wloopDeferPending(&f.env.worker.dispatch.wake),
               "blocked wire polled or overflowed");
    if (finish)
    {
#ifdef TEST_HTTP_CLIENT
        tunnelCloseFrom(f.prev, f.owner_line, NULL);
#else
        tunnelCloseFrom(f.next, state()->service_line, NULL);
#endif
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not transfer the response to the wire");
        twfRequire(lineCanStartWork(f.line, f.http) && state()->close_drain_timer != NULL,
                   "detached HTTP/2 provider lost its independent deadline");
    }
#ifdef TEST_HTTP_CLIENT
    tunnelUnblockUpstreamPayload(f.next, f.line);
#else
    tunnelUnblockDownstreamPayload(f.prev, f.line);
#endif
    httpTestSettle(f.env.loop);
    twfRequire(f.delivered == kBodyBytes && ! h2DataRetainedCharge(&state()->h2_data) &&
                   lineIsAlive(f.line) == ! finish,
               "wire did not drain its complete provider after unblock");
    teardown();
}

int main(void)
{
#ifdef TEST_HTTP_CLIENT
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "WebSocket masking source setup failed");
    frandInit();
#endif
#ifndef TEST_HTTP_CLIENT
    caseHeaderBytes();
    checkRequestFraming(caseRequestFraming);
    caseWebSocketCloseAfterYield();
#endif
    for (unsigned websocket = 0; websocket < 2; ++websocket)
    {
        for (unsigned coalesced = 0; coalesced < 2; ++coalesced)
            caseLargeBody(websocket, coalesced);
        caseNestedBody(websocket, false);
        caseNestedBody(websocket, true);
        caseSmallRetainedTail(websocket);
    }
    for (unsigned trailer = 0; trailer < 2; ++trailer)
        for (unsigned overflow = 0; overflow < 2; ++overflow)
            for (unsigned terminated = 0; terminated < 2; ++terminated)
                caseMetadataLimit(trailer, overflow, terminated);
    caseInvalidWebSocketHeader();
    caseSmallWebSocketMessages(kSingleRead);
    caseSmallWebSocketMessages(kSplitRead);
    caseSmallWebSocketMessages(kResumeRead);
    caseSmallWebSocketMessages(kCancelRead);
    caseHttp2CursorCharge(false);
    caseHttp2CursorCharge(true);
    caseBlockedHttp2Output(false);
    caseBlockedHttp2Output(true);
    for (unsigned websocket = 0; websocket < 2; ++websocket)
    {
        caseHttp2Data(websocket, false, false, false);
        caseHttp2Data(websocket, false, false, true);
        caseHttp2Data(websocket, true, false, false);
        caseHttp2Data(websocket, true, true, false);
    }
#ifdef TEST_HTTP_CLIENT
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
#endif
    return 0;
}
