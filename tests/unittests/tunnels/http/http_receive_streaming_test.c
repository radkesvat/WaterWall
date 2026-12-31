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
#include "tunnel_flow_advanced.h"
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
#include "fixtures/buffer_allocation_ledger.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/payload_gate.h"
#include "http_managed_fixture.h"
#include "wloop_internal.h"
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
    uint32_t         delivered;
    uint32_t         calls;
    uint32_t         depth;
    uint32_t         max_depth;
    bool             websocket;
    bool             single_feed;
    bool             inject;
    bool             close;
    bool             reader_cleaned;
    tunnel_drain_t   reader_drain;
} receive_fixture_t;

static receive_fixture_t f;
static bool              retain_carrier;

#ifdef WW_TEST_HTTP_TLS
#include "../tls/tls_peer_fixture.h"
#include "TcpAdapterCommon/adapter_io.h"
#include "TlsClient/interface.h"
#include "TlsServer/structure.h"
#include "wfrand.h"
#include <sys/eventfd.h>

static struct
{
    tls_peer_t          peer;
    local_idle_table_t *idle;
    int                 fd;
    size_t              pending;
    bool                enabled, shaped, park_wire, armed;
    unsigned            short_writes;
} secure;

static input_result_t tlsCapture(tunnel_t *wire, line_t *line, input_t *input);
static void tlsTakePlaintext(void);

static tunnel_t *tlsWire(void)
{
    return kWireOutputUpstream ? f.next : f.prev;
}

/* Use a real writable poll descriptor and the production adapter in both
 * directions. Only the send syscall is scripted in http2_dispatch_cases.h.
 * The event counter can hold writability across arbitrary worker yields. */
static void tlsAttachWire(tunnel_t *wire, line_t *line)
{
    secure.fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    twfRequire(secure.fd >= 0, "could not create the TCP readiness descriptor");
    wio_t *io = wioGet(f.env.loop, secure.fd);
    twfRequire(io != NULL, "TCP WIO adoption failed");
    wioSetType(io, WIO_TYPE_TCP);
    io->connected = kWireOutputUpstream;
    secure.idle   = localIdleTableCreate(f.env.loop);
    twfRequire(tcpAdapterAttach(wire, line, io, secure.idle, kWireOutputUpstream, 60000, 60000),
               "TCP adapter registration failed");
}

static tunnel_t *tlsCreateWire(void)
{
    tunnel_t *wire = tunnelCreate(NULL, sizeof(twf_trace_t *), sizeof(tcp_adapter_t));
    twfRequire(wire != NULL, "TCP wire allocation failed");
    *(twf_trace_t **) tunnelGetState(wire) = &f.trace;
    wire->fnInitU                          = tlsAttachWire;
    wire->fnEstD                           = twfPrevEst;
    wire->onLineCleanup                    = tcpAdapterCleanup;
    return wire;
}

static void tlsFinishHandshake(void)
{
    if (! secure.enabled)
        return;
    bool ready = false;
    for (unsigned round = 0; ! ready; ++round)
    {
        twfRequire(round < 8 && lineIsAlive(f.line), "TLS wire handshake stalled");
        ready = tlsPeerHandshake(&secure.peer);
        tlsPeerSubmit(&secure.peer, tlsWire(), f.line);
        httpTestSettle(f.env.loop);
    }
    tlsTakePlaintext();
}
#endif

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
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
        twfRequire(SSL_write(secure.peer.ssl, bytes, (int) length) == (int) length,
                   "TLS peer could not submit wire credit");
        tlsPeerSubmit(&secure.peer, tlsWire(), f.line);
        return;
    }
#endif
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

static input_result_t discardWire(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static input_result_t receiveBody(tunnel_t *t, line_t *line, input_t *incoming)
{
    sbuf_t *buf = inputTake(incoming);
    discard t;
    ++f.depth;
    f.max_depth = max(f.max_depth, f.depth);
    ++f.calls;
    if (f.single_feed)
        twfRequire(tunnelInputBytes(f.http, f.line, ! kWireOutputUpstream) == 0,
                   "HTTP/2 handed off DATA before consuming the wire slice");
    const uint32_t length = sbufGetLength(buf);
    const uint8_t *bytes  = sbufGetRawPtr(buf);
    for (uint32_t i = 0; i < length; ++i)
        twfRequire(bytes[i] == pattern(f.delivered + i), "decoded body bytes or FIFO order changed");
    f.delivered += length;
    lineReuseBuffer(line, buf);
    if (f.inject)
    {
        f.inject = false;
        /* A later delivery waits on this line, outside the receive
         * queue budget. The original handler keeps its entire suffix. */
        receivePattern(kOuterBytes, kNestedBytes);
        twfRequire(f.calls == 1 && lineCanStartWork(f.line, f.http), "busy reader ran or refused new input");
    }
    if (f.close)
    {
        f.close = false;
        tunnelCloseFrom(t, line);
    }
    --f.depth;
    return kInputReady;
}

static void parserInit(tunnel_t *http, line_t *line)
{
    httpInitialize(lineGetState(line, http), http, line);
#ifndef TEST_HTTP_CLIENT
    state()->service_started = true;
#endif
    tunnelNextUpstreamInit(http, line);
}

static void setupBase(uint32_t large, uint32_t small)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetupWithSmallBuffers(&f.env, large, small, 0);
    f.http = tunnelCreate(NULL, sizeof(http_tstate_t), sizeof(http_lstate_t));
    twfRequire(f.http != NULL, "HTTP fixture tunnel allocation failed");
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
        f.prev = kWireOutputUpstream ? twfCreatePrevTunnel(&f.trace) : tlsCreateWire();
        f.next = kWireOutputUpstream ? tlsCreateWire() : twfCreateNextTunnel(&f.trace);
        tlsPeerCreate(&secure.peer,
                      kWireOutputUpstream,
                      kWireOutputUpstream ? tlsclientTunnelCreate : tlsserverTunnelCreate,
                      secure.shaped ? kTlsPeerPadded : kTlsPeerUnshaped);
        tunnel_t *path[] = {f.prev,
                            kWireOutputUpstream ? f.http : secure.peer.tls,
                            kWireOutputUpstream ? secure.peer.tls : f.http,
                            f.next};
        for (size_t i = 1; i < ARRAY_SIZE(path); ++i)
            tunnelBind(path[i - 1], path[i]);
        discard twfChainCreate(path, ARRAY_SIZE(path), false);
    }
    else
#endif
    {
        f.prev = twfCreatePrevTunnel(&f.trace);
        f.next = twfCreateNextTunnel(&f.trace);
        tunnelBind(f.prev, f.http);
        tunnelBind(f.http, f.next);
        discard httpTestChain(f.http);
    }
    f.owner_line = httpTestLine(f.prev);
    f.line       = f.owner_line;
#ifdef TEST_HTTP_CLIENT
    f.prev->fnPayloadD      = receiveBody;
    f.next->fnPayloadU      = discardWire;
    f.http->fnPayloadD      = httpclientTunnelDownstreamPayload;
    f.http->fnFinishD       = httpclientTunnelDownstreamFinish;
    f.http->fnFinishU       = httpclientTunnelUpstreamFinish;
    f.http->onProtocolProgress = httpclientProgress;
    f.http->onLineCleanup   = httpclientCleanupLine;
    f.http->onRetryUpstream = httpclientWireReady;
#else
    f.next->fnPayloadU        = receiveBody;
    f.prev->fnPayloadD        = discardWire;
    f.http->fnPayloadU        = httpserverTunnelUpstreamPayload;
    f.http->fnFinishU         = httpserverTunnelUpstreamFinish;
    f.http->onProtocolProgress = httpserverProgress;
    f.http->onLineCleanup     = httpserverCleanupLine;
    f.http->onRetryDownstream = httpserverWireReady;
    f.http->fnFinishD         = httpserverTunnelDownstreamFinish;
#endif
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
#ifdef TEST_HTTP_CLIENT
        f.next->fnPayloadU = tlsCapture;
#else
        tlsAttachWire(f.prev, f.line);
        f.prev->fnPayloadD = tlsCapture;
#endif
    }
#endif
    ((http_tstate_t *) tunnelGetState(f.http))->h2_limits = (h2_limits_t) {kH2DataDefaultLimit, 1048576, 1048576};
}

static void setup(bool websocket)
{
    setupBase(4096, kTwfDefaultSmallBufferSize);
    f.http->fnInitU = parserInit;
    tunnelNextUpstreamInit(f.prev, f.line);
    memoryZero(&f.trace, sizeof(f.trace));
    state()->runtime_proto     = kRuntimeHttp1;
    state()->h1_headers_parsed = true;
    if (! websocket)
        state()->h1_body_mode = kBodyChunked;
    state()->websocket_active                                     = websocket;
    ((http_tstate_t *) tunnelGetState(f.http))->websocket_enabled = websocket;
    f.websocket                                                   = websocket;
}

static void teardown(void)
{
    http_tstate_t *ts = tunnelGetState(f.http);
    if (lineCanStartWork(f.owner_line, f.prev))
        tunnelCloseFrom(f.prev, f.owner_line);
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
#ifdef WW_TEST_HTTP_TLS
    if (secure.enabled)
    {
        twfRequire(! secure.pending && ! wioExists(f.env.loop, secure.fd), "wire retained ciphertext or socket");
        localidletableDestroy(secure.idle);
        tlsPeerDestroy(&secure.peer);
        memoryZero(&secure, sizeof(secure));
    }
#endif
    tunnelDestroy(f.prev);
    tunnelDestroy(f.http);
    tunnelDestroy(f.next);
    twfWorkerEnvTeardown(&f.env);
}

static void setupRequest(void)
{
    setupBase(4096, kTwfDefaultSmallBufferSize);
    http_tstate_t *ts = tunnelGetState(f.http);
    ts->version_mode  = kHttpVersionModeHttp1;
#ifdef TEST_HTTP_CLIENT
    ts->method      = (char *) "POST";
    ts->method_enum = kHttpPost;
    ts->path        = (char *) "/";
    ts->user_agent  = (char *) "fixture";
    stringCopy(ts->authority, "unit.test");
    ts->start_mode  = kHttpClientStartHttp1;
    f.http->fnInitU = httpclientTunnelUpstreamInit;
    tunnelNextUpstreamInit(f.prev, f.line);
#else
    ts->status_code = 200;
    httpserverSplitInitWorkers(ts);
    f.http->fnInitU = httpserverTunnelUpstreamInit;
    tunnelNextUpstreamInit(f.prev, f.line);
    twfRequire(! f.trace.next_init, "service initialized before a complete request");
#endif
}

static void readerCleanup(tunnel_t *reader, line_t *line, line_cleanup_reason_t reason)
{
    twfRequire(! f.reader_cleaned && line == f.line && reader == (kWireOutputUpstream ? f.prev : f.next),
               "unexpected or repeated HTTP reader cleanup");
    twfRequire((reason == kLineCleanupAbort) == line->aborting, "wrong cleanup reason for HTTP reader");
    f.reader_cleaned = true;
}

static void startHttp1Body(const char *framing)
{
    setupRequest();
    tunnel_t *reader      = kWireOutputUpstream ? f.prev : f.next;
    reader->onLineCleanup = readerCleanup;
    char        header[128];
    const char *start = kWireOutputUpstream ? "HTTP/1.1 200 OK\r\n" : "POST / HTTP/1.1\r\nHost: unit.test\r\n";
    const int   n     = snprintf(header, sizeof(header), "%s%s\r\n", start, framing);
    twfRequire(n > 0 && (size_t) n < sizeof(header), "HTTP header fixture overflow");
    receiveBytes(header, n);
    twfRequire(state()->h1_headers_parsed && f.trace.next_init == 1, "HTTP framing was not accepted");
}

static void requireHttp1End(bool complete)
{
    twfRequire(! lineIsAlive(f.line) && f.reader_cleaned && f.line->aborting == ! complete &&
                   f.trace.prev_finish == (kWireOutputUpstream && complete) &&
                   f.trace.next_finish == (! kWireOutputUpstream && complete),
               "HTTP reported the wrong ending for the decoded body");
    twfRequireLineStateZeroed(f.line, f.http, "HTTP retained parser state after EOF");
}

static void caseHttp1BodyEof(bool deferred)
{
    static const struct
    {
        const char *framing;
        const char *wire;
        const char *body;
        bool        complete;
    } cases[] = {
        {"Content-Length: 0\r\n", "", "", true},
        {"Content-Length: 6\r\n", "", "", false},
        {"Content-Length: 6\r\n", "abc", "abc", false},
        {"Content-Length: 6\r\n", "abcdef", "abcdef", true},
        {"Transfer-Encoding: chunked\r\n", "", "", false},
        {"Transfer-Encoding: chunked\r\n", "0\r\n\r\n", "", true},
        {"Transfer-Encoding: chunked\r\n", "6\r\nabc", "abc", false},
        {"Transfer-Encoding: chunked\r\n", "6\r\nabcdef", "abcdef", false},
        {"Transfer-Encoding: chunked\r\n", "6\r\nabcdef\r\n", "abcdef", false},
        {"Transfer-Encoding: chunked\r\n", "6\r\nabcdef\r\n0\r\nX-Ok: yes\r\n\r", "abcdef", false},
        {"Transfer-Encoding: chunked\r\n", "6\r\nabcdef\r\n0\r\nX-Ok: yes\r\n\r\n", "abcdef", true},
#ifdef TEST_HTTP_CLIENT
        {"", "abc", "abc", true}, // Close-delimited response.
#endif
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        if (deferred && ! *cases[i].wire)
            continue;
        twfSetCase(deferred ? "HTTP/1 validates EOF after draining held input"
                            : "HTTP/1 validates body framing at EOF");
        startHttp1Body(cases[i].framing);
        uint8_t bytes[6];
        f.trace.capture          = bytes;
        f.trace.capture_capacity = sizeof(bytes);
        f.prev->fnPayloadD       = twfPrevPayload;
        f.next->fnPayloadU       = twfNextPayload;
        if (deferred)
        {
            if (kWireOutputUpstream)
                tunnelHoldDownstreamInput(f.prev, f.line);
            else
                tunnelHoldUpstreamInput(f.next, f.line);
        }
        if (*cases[i].wire)
            receiveBytes(cases[i].wire, strlen(cases[i].wire));
        tunnelCloseFrom(kWireOutputUpstream ? f.next : f.prev, f.line);
        if (deferred)
        {
            httpTestSettle(f.env.loop);
            twfRequire(tunnelFinishIsDeferred(f.http, f.line) && ! f.trace.capture_len,
                       "HTTP decided EOF before the accepted body could drain");
            if (kWireOutputUpstream)
                tunnelReleaseDownstreamInput(f.prev, f.line);
            else
                tunnelReleaseUpstreamInput(f.next, f.line);
        }
        httpTestSettle(f.env.loop);
        twfRequire(f.trace.capture_len == strlen(cases[i].body) && ! memcmp(bytes, cases[i].body, f.trace.capture_len),
                   "HTTP changed the available body prefix");
        requireHttp1End(cases[i].complete);
        teardown();
    }
}

static void receiveBodyBeforeEof(void *unused)
{
    discard unused;
    receivePattern(0, kOuterBytes);
}

static void caseHttp1ReaderEof(void)
{
    twfSetCase("HTTP stops waiting for a reader that is draining its last accepted write");
    char framing[64];
    snprintf(framing, sizeof(framing), "Content-Length: %u\r\n", (unsigned) kOuterBytes);
    startHttp1Body(framing);
    tunnel_t          *reader = kWireOutputUpstream ? f.prev : f.next;
    twf_payload_gate_t gate   = {0};
    twfSubmitWhileBusy(&gate, reader, f.line, ! kWireOutputUpstream, receiveBodyBeforeEof, NULL);
    twfRequire(! f.delivered && state()->receive.held && httpReceiveCanResume(&state()->receive) &&
                   tunnelReceiverPayloadPending(reader, f.line, ! kWireOutputUpstream),
               "expected a parked body slice followed by a WW receive suffix");

    tunnelCloseAfterInput(reader, f.line, ! kWireOutputUpstream);
    twfRequire(! wloopDeferPending(&f.env.worker.dispatch.wake) && ! f.reader_cleaned && ! f.delivered,
               "the parser polled a closed reader or canceled its last write");
    twfReleasePayload(&gate);
    httpTestSettle(f.env.loop);
    // CloseAfterInput runs the reader's own Finish before notifying the wire.
    twfRequire(! lineIsAlive(f.line) && ! f.line->aborting && f.reader_cleaned &&
                   f.delivered == kHttpReceiveSliceBytes && f.trace.prev_finish == 1 && f.trace.next_finish == 1,
               "the last accepted slice did not drain before reader retirement");
    teardown();
}

static void caseHttp1EofAtYield(bool complete)
{
    twfSetCase("HTTP/1 EOF waits for the last receive slice before deciding whether the body was short");
    const uint32_t declared = kTunnelPayloadHandoffBytes + 6;
    const uint32_t received = complete ? declared : declared - 3;
    char           framing[64];
    snprintf(framing, sizeof(framing), "Content-Length: %u\r\n", (unsigned) declared);
    startHttp1Body(framing);
    wloopEnterOperation();
    receivePattern(0, received);
    twfRequire(f.delivered == kTunnelPayloadHandoffBytes && state()->h1_body_remaining == 6 &&
                   httpReceiveCanResume(&state()->receive),
               "HTTP did not yield with six bytes left to decode");
    tunnelCloseFrom(kWireOutputUpstream ? f.next : f.prev, f.line);
    twfRequire(tunnelFinishIsDeferred(f.http, f.line) && ! f.reader_cleaned, "HTTP closed during a receive yield");
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequireEqualU32(f.delivered, received, "HTTP lost the final receive slice");
    requireHttp1End(complete);
    teardown();
}

#ifndef TEST_HTTP_CLIENT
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
        twfRequire(f.trace.next_payload == 0 && f.trace.prev_finish == 1 && ! f.trace.next_init &&
                       ! f.trace.next_finish,
                   "invalid request framing reached the service");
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
        twfRequire(f.trace.prev_finish == 1 && ! f.trace.next_init && ! f.trace.next_finish,
                   "HTTP accepted a malformed header");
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
    twfRequire(state()->receive.held || tunnelInputBytes(f.http, f.line, ! kWireOutputUpstream) <= kHttp1MaxHeaderBytes,
               "HTTP retained too many undecoded bytes");
    const sbuf_t *decoded = state()->receive.decoded;
    twfRequire(! decoded || sbufGetLength(decoded) <= kHttpReceiveSliceBytes + 125,
               "HTTP retained more than one decoded DATA batch");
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
        httpTestSettle(f.env.loop);
        offset += length;
        twfRequireEqualU32(f.delivered, offset, "HTTP waited for a complete peer-declared body");
        requireBounded();
    }
    twfRequire(f.calls > 1, "large body was not delivered in bounded pieces");
    teardown();
}

static void caseReplayReblocks(bool websocket)
{
    twfSetCase("HTTP holds one wire Pause through a replay that yields again");
    setup(websocket);
    startBody();
    wloopEnterOperation();
    receivePattern(0, kBodyBytes);
    receivePattern(kBodyBytes, kBodyBytes);
    twfRequire(tunnelReceiverPayloadPending(f.http, f.line, ! kWireOutputUpstream),
               "second wire delivery escaped the receive gate");
    twfRequire(tunnelConsumerPaused(kWireOutputUpstream ? f.next : f.prev, f.line, ! kWireOutputUpstream),
               "HTTP resumed its wire before replay finished");
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequireEqualU32(f.delivered, 2 * kBodyBytes, "wire replay lost a body suffix");
    twfRequire(! tunnelConsumerPaused(kWireOutputUpstream ? f.next : f.prev, f.line, ! kWireOutputUpstream),
               "HTTP kept its wire paused after replay");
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
    httpTestSettle(f.env.loop);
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
    {
        twfRequire(f.line->aborting && ! f.trace.prev_finish && ! f.trace.next_finish,
                   "invalid chunk framing after acceptance completed an incomplete body");
        twfRequireLineStateZeroed(f.line, f.http, "oversized HTTP chunk metadata remained admitted");
    }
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
    twfRequire(nghttp2_session_callbacks_new(&ts->cbs) == 0, "HTTP/2 callbacks allocation failed");
#ifdef TEST_HTTP_CLIENT
    httpclientTransportInitializeHttp2Callbacks(ts->cbs);
    ts->method = (char *) "POST";
    ts->path   = (char *) "/";
    ts->scheme = (char *) "http";
    stringCopy(ts->authority, "unit.test");
    twfRequire(httpclientBuildHttp2Headers(ts), "HTTP/2 headers setup failed");
    ts->stay_alive   = retain_carrier;
    ts->start_mode   = kHttpClientStartHttp2;
    ts->worker_count = 1;
    ts->workers      = memoryAllocateZero(sizeof(*ts->workers));
    list_init(&ts->workers[0].split_closes);
    f.http->fnInitU = httpclientTunnelUpstreamInit;
    tunnelNextUpstreamInit(f.prev, f.owner_line);
#ifdef WW_TEST_HTTP_TLS
    tlsFinishHandshake();
#endif
    if (retain_carrier)
    {
        f.line = state()->carrier_line;
        twfRequire(f.line && f.line != f.owner_line && state()->line_role == kHttpClientLineCarrier &&
                       state()->application_line == f.owner_line && ts->workers[0].owned_lines == state(),
                   "stay-alive did not retain an independent carrier");
        lineRef(f.line);
    }
    else
        twfRequire(! state()->carrier_line && state()->line_role == kHttpClientLineDirect &&
                       lineTunnelIsAttached(f.line, f.next) && ! ts->workers[0].owned_lines,
                   "one-to-one client unexpectedly created another line");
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
#ifdef WW_TEST_HTTP_TLS
    tlsFinishHandshake();
#endif
    twfRequire(! state()->service_started && ! f.trace.next_init, "server published service before request HEADERS");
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
    twfRequire(state()->h2_stream_id == 1 && ! state()->h2_request_rejected && state()->service_started &&
                   f.trace.next_init == 1 && lineTunnelIsAttached(f.line, f.next),
               "HTTP/2 request stream did not open");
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

static void requireTruncatedInput(void)
{
    tunnelCloseFrom(kWireOutputUpstream ? f.next : f.prev, f.line);
    httpTestSettle(f.env.loop);
    twfRequire(! lineIsAlive(f.line) && f.line->aborting && ! f.trace.prev_finish && ! f.trace.next_finish &&
                   ! lineInputCost(f.line, ! kWireOutputUpstream).charge,
               "truncated HTTP wire ended successfully or retained storage");
    twfRequireLineStateZeroed(f.line, f.http, "truncated HTTP wire retained parser state");
    teardown();
}

static void caseTruncatedInput(void)
{
    twfSetCase("HTTP EOF rejects a partial opening, including an intervening empty arrival");
    setupRequest();
    const char *opening = kWireOutputUpstream ? "HTTP/1.1 200 OK\r\n" : "POST / HTTP/1.1\r\n";
    receiveBytes(opening, (uint32_t) strlen(opening));
    receiveBytes("", 0);
    twfRequire(tunnelInputBytes(f.http, f.line, ! kWireOutputUpstream) == strlen(opening),
               "empty arrival removed the opening prefix");
    requireTruncatedInput();

    twfSetCase("HTTP EOF rejects a complete WebSocket header with a missing body");
    setup(true);
    uint8_t        header[14];
    const uint32_t length = frameHeader(header, 1, 2);
    receiveBytes(header, length);
    twfRequire(state()->websocket_decoder.active && ! tunnelInputHasItem(f.http, f.line, ! kWireOutputUpstream),
               "WebSocket header did not advance to the empty body cursor");
    requireTruncatedInput();

    /* nghttp2 can consume a partial header or DATA frame internally. */
    const uint8_t data[] = {0, 0, 1, NGHTTP2_DATA, 0, 0, 0, 0, 1};
    for (size_t split = 1; split <= sizeof(data); ++split)
    {
        twfSetCase("HTTP/2 EOF rejects an incomplete library frame");
        prepareHttp2(false, false, kTwfDefaultSmallBufferSize);
        receiveBytes(data, (uint32_t) split);
        requireTruncatedInput();
    }
}

static void caseHttp2CursorCharge(bool overflow)
{
    twfSetCase(overflow ? "HTTP/2 rejects an oversized receive cursor at the first yield"
                        : "HTTP/2 retains a receive cursor at the exact charge limit");
    prepareHttp2(true, false, kTwfDefaultSmallBufferSize);
    /* The first turn consumes one MiB of wire bytes. WW compacts the
     * oversized backing and charges the exact suffix plus its descriptor. */
    sbuf_t      *wire      = http2DataInput(false, 8U << 20);
    const size_t remaining = sbufGetLength(wire) - kTunnelPayloadHandoffBytes;
    size_t       capacity, charge;
    twfRequire(sbufTryComputeCapacity(remaining, bufferpoolGetLargeBufferPadding(f.env.pool), &capacity) &&
                   sbufTryComputeQueueCharge(capacity, &charge),
               "HTTP/2 suffix geometry failed");
    charge += tunnelInputSegmentSize();
    const bool upstream = ! kWireOutputUpstream;
    twfRequire(lineTryRebindBudget(f.http, f.line, upstream, NULL, charge - (overflow ? 1U : 0U)),
               "could not bind HTTP/2 input charge");
    wloopEnterOperation();
    httpReceive(f.http, f.line, wire);
    if (! overflow)
        twfRequire(lineCanStartWork(f.line, f.http) && state()->receive.held &&
                       tunnelInputBytes(f.http, f.line, upstream) == remaining &&
                       lineInputCost(f.line, upstream).charge == charge,
                   "HTTP/2 failed to retain the exact-limit cursor");
    wloopLeaveOperation(f.env.loop);
    if (overflow)
    {
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "HTTP/2 companion close turn failed");
        httpTestSettle(f.env.loop);
        twfRequire(f.delivered > 0 && f.delivered <= kTunnelPayloadHandoffBytes && ! lineIsAlive(f.line) &&
                       f.line->aborting && ! f.trace.prev_finish && ! f.trace.next_finish,
                   "oversized cursor bypassed the yield or reported orderly completion");
        twfRequireLineStateZeroed(f.line, f.http, "HTTP/2 cursor survived rejection");
    }
    else
    {
        httpTestSettle(f.env.loop);
        twfRequire(lineCanStartWork(f.line, f.http) && f.delivered == kBodyBytes && ! state()->receive.held &&
                       ! tunnelInputHasItem(f.http, f.line, upstream) && ! lineInputCost(f.line, upstream).charge,
                   "HTTP/2 failed to drain and release the exact-limit cursor");
        requireBounded();
    }
    teardown();
}

static void caseHttp2DataBatch(bool close)
{
    twfSetCase(close ? "HTTP/2 Finish during the first DATA handoff discards the queued suffix"
                     : "HTTP/2 delivers separate DATA chunks in order from one receive slice");
    prepareHttp2(false, false, kTwfDefaultSmallBufferSize);
    f.single_feed = true;
    f.close       = close;
    enum
    {
        kChunks = 16
    };
    uint8_t wire[kChunks * (HTTP2_FRAME_HDLEN + 1)];
    for (unsigned i = 0; i < kChunks; ++i)
    {
        uint8_t             *frame  = wire + i * (HTTP2_FRAME_HDLEN + 1);
        const http2_frame_hd header = {.length = 1, .type = kHttP2Data, .stream_id = 1};
        http2FrameHdPack(&header, frame);
        frame[HTTP2_FRAME_HDLEN] = pattern(i);
    }
    receiveBytes(wire, sizeof(wire));
    httpTestSettle(f.env.loop);
    const uint32_t expected = close ? 1 : kChunks;
    twfRequire(f.calls == expected && f.delivered == expected && f.max_depth == 1,
               "HTTP/2 merged, lost or replayed a DATA chunk");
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
            tunnelHoldDownstreamInput(f.prev, f.owner_line);
#else
            tunnelHoldUpstreamInput(f.next, f.line);
#endif
        }
        while (offset < written)
        {
            uint32_t length = min(16393U, written - offset);
            /* Keep this blocked burst within WW's Payload budget
             * including event records. A 64 KiB pool checkout for
             * every 16 KiB fragment would exceed it before release. */
            sbuf_t *piece = twfTrackAcquired(sbufCreateWithPadding(length, 0));
            sbufSetLength(piece, length);
            sbufWriteLarge(piece, wire + offset, length);
            httpReceive(f.http, f.line, piece);
            offset += length;
            requireBounded();
            if (block)
            {
                if (offset <= 2 * kTunnelPayloadHandoffBytes + 65536)
                    continue;
                twfRequire(! f.delivered && state()->receive.held && ! wloopDeferPending(&f.env.worker.dispatch.wake),
                           "blocked consumer was polled");
#ifdef TEST_HTTP_CLIENT
                tunnelReleaseDownstreamInput(f.prev, f.owner_line);
#else
                tunnelReleaseUpstreamInput(f.next, f.line);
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

static uint32_t writeEmptyFrame(uint8_t *wire, uint8_t opcode)
{
    wire[0] = 0x80 | opcode;
    wire[1] = kWireOutputUpstream ? 0 : 0x80;
#ifdef TEST_HTTP_CLIENT
    return 2;
#else
    memoryCopy(wire + 2, mask, sizeof(mask));
    return 2 + sizeof(mask);
#endif
}

static uint32_t writeSmallMessages(uint8_t *wire, uint32_t length, uint32_t messages)
{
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

static void caseWebSocketCloseAtEof(void)
{
    twfSetCase("HTTP/1 WebSocket drains Close behind a yielded body at wire EOF");
    setup(true);
    enum
    {
        kMessages = 65
    };
    uint8_t  wire[7 * kMessages + 6];
    uint32_t length = writeSmallMessages(wire, 0, kMessages);
    length += writeEmptyFrame(wire + length, 8);
    wloopEnterOperation();
    receiveBytes(wire, length);
    twfRequire(f.calls == 64 && state()->receive.held, "WebSocket receive did not yield before Close");
    tunnelCloseFrom(kWireOutputUpstream ? f.next : f.prev, f.line);
    twfRequire(tunnelFinishIsDeferred(f.http, f.line), "wire EOF overtook the final message");
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(f.delivered == kMessages && ! lineIsAlive(f.line) && ! f.line->aborting &&
                   f.trace.prev_finish == (unsigned) kWireOutputUpstream &&
                   f.trace.next_finish == (unsigned) ! kWireOutputUpstream,
               "WebSocket did not deliver the last body before an orderly Finish");
    teardown();
}

static void caseWebSocketEventBatch(bool http2)
{
    twfSetCase("WebSocket yields after empty data and control frames");
    if (http2)
        prepareHttp2(true, true, SMALL_BUFFER_SIZE);
    else
        setup(true);
    uint8_t  wire[HTTP2_FRAME_HDLEN + 64 * 6 + 7];
    uint32_t length = http2 ? HTTP2_FRAME_HDLEN : 0;
    for (unsigned i = 0; i < 64; ++i)
        length += writeEmptyFrame(wire + length, (i & 1) ? 2 : 10);
    length = writeSmallMessages(wire, length, 1);
    if (http2)
    {
        const http2_frame_hd header = {.length = length - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
        http2FrameHdPack(&header, wire);
    }
    wloopEnterOperation();
    receiveBytes(wire, length);
    twfRequire(! f.delivered && state()->receive.held && state()->receive.websocket_blocked,
               "empty data and control frames bypassed the receive turn limit");
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(f.delivered == 1 && ! state()->receive.held && ! state()->receive.decoded &&
                   ! lineInputCost(f.line, ! kWireOutputUpstream).charge,
               "WebSocket did not drain its remaining body once without another read");
    teardown();
}

static void deferReaderFinish(tunnel_t *reader, line_t *line)
{
    twfRequire(f.trace.capture_len == 1 && ! f.reader_drain.line, "expected one accepted write before Finish");
    tunnelDeferFinish(reader, line);
    twfRequire(tunnelRetainDrain(reader, line, &f.reader_drain), "reader could not retain its write");
}

static void flushReader(void *reader)
{
    twfRequire(f.trace.capture_len == 1 && f.trace.capture[0] == pattern(0), "reader lost its pending byte");
    tunnelCompleteFinish(reader, f.line);
}

static input_result_t closeOnReply(tunnel_t *wire, line_t *line, input_t *input)
{
    sbuf_t        *buf   = inputTake(input);
    const uint8_t *frame = sbufGetRawPtr(buf);
    twfRequire(sbufGetLength(buf) == HTTP2_FRAME_HDLEN + (kWireOutputUpstream ? 6 : 2) && frame[3] == NGHTTP2_DATA &&
                   (frame[4] & NGHTTP2_FLAG_END_STREAM) && frame[HTTP2_FRAME_HDLEN] == 0x88,
               "expected a terminal WebSocket Close reply");
    ++f.calls;
    lineReuseBuffer(line, buf);
    tunnelCloseFrom(wire, line);
    return kInputReady;
}

typedef enum
{
    kRetireBeforeReply,
    kRetireOnReply,
    kDropRequiredReply
} reply_case_t;

static void caseWebSocketReplyDuringDrain(reply_case_t mode)
{
    const char *const names[] = {
        [kRetireBeforeReply] = "HTTP/2 wire retires before its queued Close reply",
        [kRetireOnReply]     = "HTTP/2 wire retires while accepting the Close reply",
        [kDropRequiredReply] = "HTTP/2 loses a required Close reply on an open wire",
    };
    twfSetCase(names[mode]);
    prepareHttp2(true, true, SMALL_BUFFER_SIZE);
    tunnel_t *reader = kWireOutputUpstream ? f.prev : f.next;
    tunnel_t *wire   = kWireOutputUpstream ? f.next : f.prev;
    uint8_t   pending;
    f.trace.capture          = &pending;
    f.trace.capture_capacity = 1;
    reader->onLineCleanup    = readerCleanup;
#ifdef TEST_HTTP_CLIENT
    reader->fnPayloadD = twfPrevPayload;
    reader->fnFinishD  = deferReaderFinish;
#else
    reader->fnPayloadU = twfNextPayload;
    reader->fnFinishU  = deferReaderFinish;
#endif
    uint8_t              data[HTTP2_FRAME_HDLEN + 7];
    const uint32_t       length = writeSmallMessages(data, HTTP2_FRAME_HDLEN, 1);
    const http2_frame_hd header = {.length = length - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
    http2FrameHdPack(&header, data);
    receiveBytes(data, length);
    httpTestSettle(f.env.loop);

    // The peer can retire as soon as its own Close has entered HTTP.
    // The reader still owns the preceding application byte in either order.
#ifdef TEST_HTTP_CLIENT
    wire->fnPayloadU      = closeOnReply;
    const uint8_t close[] = {0, 0, 2, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, 0x88, 0};
#else
    wire->fnPayloadD      = closeOnReply;
    const uint8_t close[] = {0, 0, 6, NGHTTP2_DATA, NGHTTP2_FLAG_END_STREAM, 0, 0, 0, 1, 0x88, 0x80, 1, 2, 3, 4};
#endif
    wloopEnterOperation();
    receiveBytes(close, sizeof(close));
    twfRequire(tunnelFinishIsDeferred(reader, f.line) &&
                   tunnelReceiverPayloadPending(wire, f.line, kWireOutputUpstream),
               "expected a deferred reader and a queued Close reply");
    if (mode == kRetireBeforeReply)
        tunnelCloseFrom(wire, f.line);
    else if (mode == kDropRequiredReply)
        tunnelDiscardInput(wire, f.line, kWireOutputUpstream); // Inject loss without closing the wire.
    wloopLeaveOperation(f.env.loop);
    httpTestSettle(f.env.loop);
    twfRequire(f.calls == (unsigned) (mode == kRetireOnReply) && ! lineTunnelIsAttached(f.line, f.http),
               "unexpected Close reply count or HTTP lifetime");
    const bool flushed = tunnelRunDrain(&f.reader_drain, flushReader, reader);
    twfRequire(flushed == (mode != kDropRequiredReply), "wrong reader drain outcome after HTTP/2 Close reply");
    httpTestSettle(f.env.loop);
    twfRequire(f.reader_cleaned && f.line->aborting == ! flushed && ! lineIsAlive(f.line),
               "wrong reader cleanup after HTTP/2 Close reply");
    teardown();
}

#ifndef TEST_HTTP_CLIENT
static input_result_t checkWebSocketClose(tunnel_t *prev, line_t *wire, input_t *input)
{
    sbuf_t        *buf     = inputTake(input);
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
    return kInputReady;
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
    const uint32_t offset = writeSmallMessages(wire, HTTP2_FRAME_HDLEN, kMessages);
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
    kOrderlyEof,
    kCancelRead
} message_case_t;

static void caseSmallWebSocketMessages(message_case_t mode)
{
    const char *const names[] = {
        [kSingleRead] = "HTTP/2 WebSocket delivers small messages in one read",
        [kSplitRead]  = "HTTP/2 WebSocket delivers small messages across two reads",
        [kResumeRead] = "HTTP/2 WebSocket resumes small messages without new input",
        [kOrderlyEof] = "ordered HTTP/2 EOF follows a paused WebSocket receive",
        [kCancelRead] = "HTTP/2 wire loss releases a paused WebSocket receive",
    };
    twfSetCase(names[mode]);
    const bool paused = mode == kResumeRead || mode == kCancelRead || mode == kOrderlyEof;
    /* One DATA frame fits a receive slice, but its decoded bodies together
     * exceed the destination's queue charge with production small buffers. */
    prepareHttp2(true, true, SMALL_BUFFER_SIZE);
    enum
    {
        kMessages = 2048
    };
    uint8_t              wire[HTTP2_FRAME_HDLEN + 7 * kMessages];
    const uint32_t       length = writeSmallMessages(wire, HTTP2_FRAME_HDLEN, kMessages);
    const http2_frame_hd header = {.length = length - HTTP2_FRAME_HDLEN, .type = kHttP2Data, .stream_id = 1};
    http2FrameHdPack(&header, wire);
#ifdef TEST_HTTP_CLIENT
    line_t *target = f.owner_line;
#else
    line_t *target = f.line;
#endif
    lineRef(target);
    if (paused)
    {
#ifdef TEST_HTTP_CLIENT
        tunnelHoldDownstreamInput(f.prev, target);
#else
        tunnelHoldUpstreamInput(f.next, target);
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
                       state()->receive.held && tunnelConsumerPaused(f.http, target, ! kWireOutputUpstream),
                   "HTTP/2 delivered to a blocked receiver or closed while paused");
        if (mode == kOrderlyEof)
        {
            tunnelCloseFrom(kWireOutputUpstream ? f.next : f.prev, f.line);
            httpTestSettle(f.env.loop);
            twfRequire(tunnelFinishIsDeferred(f.http, f.line) && lineHasCloseDeadline(f.line) &&
                           ! f.trace.prev_finish && ! f.trace.next_finish && ! f.delivered,
                       "clean wire EOF overtook the parser's held input");
        }
        if (mode == kCancelRead)
        {
#ifdef TEST_HTTP_CLIENT
            tunnelFailLine(f.next, f.line);
#else
            tunnelFailLine(f.prev, f.line);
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
        tunnelReleaseDownstreamInput(f.prev, target);
#else
        tunnelReleaseUpstreamInput(f.next, target);
#endif
        httpTestSettle(f.env.loop);
    }
    twfRequireEqualU32(f.delivered, kMessages, "HTTP/2 lost or duplicated small WebSocket messages");
    if (mode == kOrderlyEof)
    {
        twfRequire(! lineIsAlive(f.line) && ! lineIsAlive(target) && ! f.line->aborting &&
                       f.trace.prev_finish == (unsigned) kWireOutputUpstream &&
                       f.trace.next_finish == (unsigned) ! kWireOutputUpstream,
                   "clean wire EOF did not settle once after delivering the last message");
        lineUnref(target);
        teardown();
        return;
    }
    twfRequire(lineCanStartWork(target, f.http) && lineCanStartWork(f.line, f.http) && ! f.trace.prev_finish &&
                   ! f.trace.next_finish,
               "HTTP/2 closed after delivering small messages");
    twfRequire(! state()->receive.held && ! tunnelConsumerPaused(f.http, target, ! kWireOutputUpstream) &&
                   ! state()->receive.decoded && ! tunnelInputHasItem(f.http, f.line, ! kWireOutputUpstream),
               "HTTP/2 retained input or pressure after delivering small messages");
    requireBounded();
    lineUnref(target);
    teardown();
}

static input_result_t checkWireData(tunnel_t *t, line_t *wire, input_t *input)
{
    sbuf_t        *buf = inputTake(input);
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
    return kInputReady;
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
    twfRequire(! httpOutputAtLimit(kTunnelPayloadHandoffBytes - 1, 63) &&
                   httpOutputAtLimit(kTunnelPayloadHandoffBytes, 63) && httpOutputAtLimit(64 * 1024, 64),
               "HTTP output did not yield at the byte and span boundaries independently");
    sbuf_t *body = allocateInput(kBodyBytes);
    for (uint32_t i = 0; i < kBodyBytes; ++i)
        sbufGetMutablePtr(body)[i] = pattern(i);
#ifdef TEST_HTTP_CLIENT
    f.next->fnPayloadU = checkWireData;
    f.http->fnPayloadU = httpclientTunnelUpstreamPayload;
    tunnelHoldUpstreamInput(f.next, f.line);
    tunnelNextUpstreamPayload(f.prev, f.owner_line, body);
#else
    f.prev->fnPayloadD = checkWireData;
    f.http->fnPayloadD = httpserverTunnelDownstreamPayload;
    tunnelHoldDownstreamInput(f.prev, f.line);
    tunnelPrevDownstreamPayload(f.next, f.line, body);
#endif
    twfRequire(state()->h2_output.waiting && tunnelNeighborPayloadBlocked(f.http, f.line, kWireOutputUpstream) &&
                   ! tunnelNeighborPayloadBlocked(f.http, f.line, ! kWireOutputUpstream),
               "parked wire output should hold only the sending direction");
    twfRequire(lineCanStartWork(f.line, f.http) && ! f.delivered &&
                   h2DataPendingBytes(&state()->h2_data) >= kBodyBytes - kTunnelPayloadHandoffBytes &&
                   ! wloopDeferPending(&f.env.worker.dispatch.wake),
               "blocked wire polled or overflowed");
    if (finish)
    {
#ifdef TEST_HTTP_CLIENT
        tunnelCloseFrom(f.prev, f.owner_line);
#else
        tunnelCloseFrom(f.next, f.line);
#endif
        twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not transfer the response to the wire");
        twfRequire(tunnelFinishIsDeferred(f.http, f.line) && lineHasCloseDeadline(f.line),
                   "HTTP/2 provider lost its closing deadline");
    }
#ifdef TEST_HTTP_CLIENT
    tunnelReleaseUpstreamInput(f.next, f.line);
#else
    tunnelReleaseDownstreamInput(f.prev, f.line);
#endif
    httpTestSettle(f.env.loop);
    twfRequire(f.delivered == kBodyBytes && ! h2DataRetainedCharge(&state()->h2_data) &&
                   lineIsAlive(f.line) == ! finish,
               "wire did not drain its complete provider after unblock");
    teardown();
}

#include "http2_dispatch_cases.h"

int main(void)
{
#if defined(TEST_HTTP_CLIENT) || defined(WW_TEST_HTTP_TLS)
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "WebSocket masking source setup failed");
    frandInit();
#endif
#ifdef WW_TEST_HTTP_TLS
    twfRequire(wCryptoGlobalInit() == kWCryptoOk, "OpenSSL startup");
#endif
    caseHttp1BodyEof(false);
    caseHttp1BodyEof(true);
    caseHttp1ReaderEof();
    caseHttp1EofAtYield(false);
    caseHttp1EofAtYield(true);
    caseWebSocketCloseAtEof();
    caseWebSocketEventBatch(false);
    caseWebSocketEventBatch(true);
#ifndef TEST_HTTP_CLIENT
    caseHeaderBytes();
    checkRequestFraming(caseRequestFraming);
    caseWebSocketCloseAfterYield();
#endif
    for (unsigned websocket = 0; websocket < 2; ++websocket)
    {
        for (unsigned coalesced = 0; coalesced < 2; ++coalesced)
            caseLargeBody(websocket, coalesced);
        caseReplayReblocks(websocket);
        caseNestedBody(websocket, false);
        caseNestedBody(websocket, true);
        caseSmallRetainedTail(websocket);
    }
    for (unsigned trailer = 0; trailer < 2; ++trailer)
        for (unsigned overflow = 0; overflow < 2; ++overflow)
            for (unsigned terminated = 0; terminated < 2; ++terminated)
                caseMetadataLimit(trailer, overflow, terminated);
    caseInvalidWebSocketHeader();
    caseWebSocketReplyDuringDrain(kRetireBeforeReply);
    caseWebSocketReplyDuringDrain(kRetireOnReply);
    caseWebSocketReplyDuringDrain(kDropRequiredReply);
    caseSmallWebSocketMessages(kSingleRead);
    caseSmallWebSocketMessages(kSplitRead);
    caseSmallWebSocketMessages(kResumeRead);
    caseSmallWebSocketMessages(kOrderlyEof);
    caseSmallWebSocketMessages(kCancelRead);
#ifdef TEST_HTTP_CLIENT
    retain_carrier = true;
    caseSmallWebSocketMessages(kOrderlyEof);
    caseSmallWebSocketMessages(kCancelRead);
    caseHttp2DataBatch(false);
    retain_carrier = false;
#endif
    caseTruncatedInput();
    caseHttp2CursorCharge(false);
    caseHttp2CursorCharge(true);
    caseHttp2DataBatch(false);
    caseHttp2DataBatch(true);
    caseBlockedHttp2Output(false);
    caseBlockedHttp2Output(true);
    http2DispatchCases();
    for (unsigned websocket = 0; websocket < 2; ++websocket)
    {
        caseHttp2Data(websocket, false, false, false);
        caseHttp2Data(websocket, false, false, true);
        caseHttp2Data(websocket, true, false, false);
        caseHttp2Data(websocket, true, true, false);
    }
#ifdef WW_TEST_HTTP_TLS
    wCryptoGlobalCleanup();
#endif
#if defined(TEST_HTTP_CLIENT) || defined(WW_TEST_HTTP_TLS)
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
#endif
    return 0;
}
