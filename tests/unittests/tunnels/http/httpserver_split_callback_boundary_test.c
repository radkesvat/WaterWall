/*
 * Covers: httpserver split callback boundary; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseUnpairedDownloadAbsorbsAllCallbacks, casePairedDownloadMapsBackpressureToMain,
 * caseTransportRoleAbsorbsAllCallbacks, caseInitializedRoleForwardsSameLine,
 * caseFinishedNextSuppressesBackpressure, caseWaitingBoundary, casePendingDownloadPressure, casePairedLargeChunk,
 * casePairedChunkBatch, caseMigrationReplay, caseSplitPathTemplates, caseSplitLongTarget, caseSplitHeaderBytes,
 * caseSplitIngressContext, caseSplitIdentifier
 * Limits: Migration substitutes pipeTo and pipeReplayUpstreamPayload; real cross-worker delivery remains
 * integration coverage. Component fixtures do not establish host-network or application-throughput behavior.
 * CTest: waterwall.httpserver_split_callback_boundary_unit
 */
/*
 * Split HttpServer transport lines stop at HttpServer: only the paired main
 * line is initialized toward next. Upstream control callbacks must therefore
 * be absorbed on transport lines or, for a paired download, translated to the
 * initialized main line.
 */
#include "HttpServer/structure.h"
#include "wloop_internal.h"

#include "fixtures/buffer_allocation_ledger.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "httpserver_request_framing_cases.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"

enum
{
    kTestLargeBufferSize  = 4096,
    kMaxRecordedCallbacks = 16
};

typedef struct callback_capture_s
{
    char     events[kMaxRecordedCallbacks + 1];
    line_t  *lines[kMaxRecordedCallbacks];
    uint32_t count;
} callback_capture_t;

static callback_capture_t *callbackCaptureGet(tunnel_t *t)
{
    return *(callback_capture_t **) tunnelGetState(t);
}

static void callbackCaptureReset(callback_capture_t *capture)
{
    memoryZero(capture, sizeof(*capture));
}

static void callbackCaptureRecord(tunnel_t *t, line_t *l, char event)
{
    callback_capture_t *capture = callbackCaptureGet(t);
    twfRequire(capture->count < kMaxRecordedCallbacks, "next callback capture overflow");

    capture->events[capture->count] = event;
    capture->lines[capture->count]  = l;
    ++capture->count;
    capture->events[capture->count] = '\0';
}

static void callbackCaptureInit(tunnel_t *t, line_t *l)
{
    callbackCaptureRecord(t, l, 'I');
}

static void callbackCaptureReferencedInit(tunnel_t *t, line_t *l)
{
    callbackCaptureInit(t, l);
    lineRef(l);
}

static void callbackCaptureEst(tunnel_t *t, line_t *l)
{
    callbackCaptureRecord(t, l, 'E');
}

static void callbackCaptureFinish(tunnel_t *t, line_t *l)
{
    callbackCaptureRecord(t, l, 'F');
}

static tunnel_t *callbackCaptureCreateNext(callback_capture_t *capture)
{
    tunnel_t *t = tunnelCreate(NULL, sizeof(callback_capture_t *), 0);
    twfRequire(t != NULL, "failed to create the callback-capturing next tunnel");

    *(callback_capture_t **) tunnelGetState(t) = capture;
    t->fnInitU                                 = callbackCaptureInit;
    t->fnEstU                                  = callbackCaptureEst;
    return t;
}

typedef struct httpserver_split_callback_fixture_s
{
    twf_worker_env_t   env;
    twf_trace_t        prev_trace;
    callback_capture_t next_capture;
    tunnel_t          *prev;
    tunnel_t          *http;
    tunnel_t          *next;
} httpserver_split_callback_fixture_t;

static uint32_t g_pool_size = kTestLargeBufferSize;

static void fixtureSetup(httpserver_split_callback_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetupWithBufferSizes(&fixture->env,
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     min(g_pool_size, (uint32_t) LARGE_BUFFER_SIZE_RAM_HIGH),
                                     64,
                                     SPLICE_PAYLOAD_LIMIT,
                                     g_pool_size);

    fixture->prev = twfCreatePrevTunnel(&fixture->prev_trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpserver_tstate_t), sizeof(httpserver_lstate_t));
    fixture->next = callbackCaptureCreateNext(&fixture->next_capture);
    twfRequire(fixture->http != NULL, "failed to create the HttpServer tunnel");

    fixture->http->fnInitU    = httpserverTunnelUpstreamInit;
    fixture->http->fnPayloadU = httpserverTunnelUpstreamPayload;
    fixture->http->fnFinishU  = httpserverTunnelUpstreamFinish;
    fixture->http->onProtocolProgress = httpserverProgress;
    fixture->http->onLineCleanup = httpserverCleanupLine;
    fixture->http->fnPayloadD = httpserverTunnelDownstreamPayload;
    fixture->http->onRetryDownstream = httpserverWireReady;
    fixture->http->fnFinishD         = httpserverTunnelDownstreamFinish;
    fixture->http->fnEstD     = httpserverTunnelDownstreamEst;
    fixture->next->fnFinishU         = callbackCaptureFinish;
    tunnelBind(fixture->prev, fixture->http);
    tunnelBind(fixture->http, fixture->next);
    discard              httpTestChain(fixture->http);
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    ts->h1_transport_mode   = kHttpH1TransportSplit;
    httpserverSplitInitWorkers(ts);
}

static line_t *fixtureCreateInitializedLine(httpserver_split_callback_fixture_t *fixture)
{
    line_t *line = httpTestLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, line);
    return line;
}

static line_t *fixtureCreateMain(httpserver_split_callback_fixture_t *fixture)
{
    line_t *main = httpTestLine(fixture->http);
    httpserverLinestateInitialize(lineGetState(main, fixture->http), fixture->http, main);
    return main;
}

static void fixtureInitializeNextForMain(httpserver_split_callback_fixture_t *fixture, line_t *main_line)
{
    tunnelNextUpstreamInit(fixture->http, main_line);

    twfRequireEqualText(fixture->next_capture.events, "I", "the main line did not initialize next exactly once");
    twfRequire(fixture->next_capture.lines[0] == main_line,
               "the main line initialized next with the wrong line pointer");
    callbackCaptureReset(&fixture->next_capture);
}

static void fixtureDestroyInitializedLine(httpserver_split_callback_fixture_t *fixture, line_t *l)
{
    tunnelCloseFrom(fixture->http, l);
    twfRequireLineStateZeroed(l, fixture->http, "HttpServer line state was not destroyed during test teardown");
    twfReleaseObservedLine(l);
}

static void fixtureTeardown(httpserver_split_callback_fixture_t *fixture)
{
    httpserverSplitDestroyWorkers(tunnelGetState(fixture->http));
    twfRequireNoLeakedBuffers();
    twfChainDestroy(fixture->http->chain);

    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static void dispatchSplitClose(httpserver_split_callback_fixture_t *fixture)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    for (unsigned i = 0; i < 4 && wloopDeferPending(&ts->split_workers[0].close_deferred); ++i)
    {
        twfRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "split close dispatch failed");
    }
    twfRequire(! wloopDeferPending(&ts->split_workers[0].close_deferred) && twfComponentTimers(fixture->env.loop) == 0,
               "split close continuation did not settle");
}

static line_t *createObservedTransport(httpserver_split_callback_fixture_t *fixture)
{
    return httpTestLine(fixture->prev);
}

static void releaseClosedTransport(line_t *line)
{
    twfReleaseObservedLine(line);
}

static void recordOwnedTransportFinish(tunnel_t *prev, line_t *line)
{
    twfRequire(! lineCanStartWork(line, prev->next), "transport Finish exposed an open HTTP producer");
    twfPrevFinish(prev, line);
}

static void finishOwnedTransport(tunnel_t *prev, line_t *line)
{
    tunnelCloseFrom(prev, line);
    twfRequire(! lineCanStartWork(line, prev), "transport remained admitted after owner close");
}

static void finishServiceFromNext(tunnel_t *next, line_t *line)
{
    lineRef(line);
    tunnelCloseFrom(next, line);
    twfRequire(! lineCanStartWork(line, next), "retired service remained admitted");
    lineUnref(line);
}

static void invokePauseResume(tunnel_t *http, line_t *l)
{
    tunnelHoldPressure(http->prev, l, false);
    twfRequire(tunnelConsumerPaused(http, l, false), "wire pressure did not reach HTTP");
    tunnelReleaseDownstreamInput(http->prev, l);
    twfRequire(! tunnelConsumerPaused(http, l, false), "released wire pressure stayed at HTTP");
}

static void requireNoNextCallbacks(const callback_capture_t *capture, const char *message)
{
    twfRequireEqualU32(capture->count, 0, message);
    twfRequireEqualText(capture->events, "", message);
}

static void requireCallbacksOnLine(const callback_capture_t *capture, line_t *expected_line, const char *message)
{
    for (uint32_t i = 0; i < capture->count; ++i)
    {
        twfRequire(capture->lines[i] == expected_line, message);
    }
}

static void requireLineUnchanged(line_t *l, uint32_t initial_refc, const char *message)
{
    twfRequire(lineIsAlive(l), message);
    twfRequireEqualU32(twfLineRefCount(l), initial_refc, message);
}

static void caseUnpairedDownloadAbsorbsAllCallbacks(void)
{
    twfSetCase("HttpServer split unpaired download callback boundary");

    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t              *download = fixtureCreateInitializedLine(&fixture);
    httpserver_lstate_t *dls      = lineGetState(download, fixture.http);
    dls->split_role               = kHttpServerSplitRoleDownload;
    const uint32_t initial_refc   = twfLineRefCount(download);

    invokePauseResume(fixture.http, download);

    requireNoNextCallbacks(&fixture.next_capture,
                           "an unpaired split download exposed a callback to an uninitialized next line");
    requireLineUnchanged(download, initial_refc, "an unpaired split download callback changed its transport line");

    fixtureDestroyInitializedLine(&fixture, download);
    fixtureTeardown(&fixture);
}

static void casePairedDownloadMapsBackpressureToMain(void)
{
    twfSetCase("HttpServer split paired download callback mapping");

    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t              *download = fixtureCreateInitializedLine(&fixture);
    line_t              *main     = fixtureCreateMain(&fixture);
    httpserver_lstate_t *dls      = lineGetState(download, fixture.http);
    httpserver_lstate_t *mls      = lineGetState(main, fixture.http);
    dls->split_role               = kHttpServerSplitRoleDownload;
    dls->split_main_line          = main;
    mls->split_role               = kHttpServerSplitRoleMain;
    mls->split_download_line      = download;
    dls->h1_response_headers_sent = true;

    fixtureInitializeNextForMain(&fixture, main);
    twfRequire(httpserverWatchDownload(dls), "paired download did not register its pressure dependency");
    const uint32_t download_refc = twfLineRefCount(download);
    const uint32_t main_refc     = twfLineRefCount(main);

    tunnelHoldPressure(fixture.prev, download, false);
    twfRequire(tunnelConsumerPaused(fixture.next, main, false), "paired download did not hold the service");
    tunnelReleaseDownstreamInput(fixture.prev, download);
    twfRequire(! tunnelConsumerPaused(fixture.next, main, false), "paired download did not release the service");
    requireNoNextCallbacks(&fixture.next_capture, "pressure triggered a service callback");
    requireLineUnchanged(download, download_refc, "a paired download callback changed its transport line");
    requireLineUnchanged(main, main_refc, "a paired download callback changed its main line");

    fixtureDestroyInitializedLine(&fixture, download);
    fixtureDestroyInitializedLine(&fixture, main);
    fixtureTeardown(&fixture);
}

static void caseTransportRoleAbsorbsAllCallbacks(httpserver_split_role_t role, const char *case_name)
{
    twfSetCase(case_name);

    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t              *transport = fixtureCreateInitializedLine(&fixture);
    httpserver_lstate_t *ls        = lineGetState(transport, fixture.http);
    ls->split_role                 = role;
    const uint32_t initial_refc    = twfLineRefCount(transport);

    invokePauseResume(fixture.http, transport);

    requireNoNextCallbacks(&fixture.next_capture, "a split transport role exposed a callback to next");
    requireLineUnchanged(transport, initial_refc, "a split transport callback changed its line");

    fixtureDestroyInitializedLine(&fixture, transport);
    fixtureTeardown(&fixture);
}

static void caseInitializedRoleForwardsSameLine(httpserver_split_role_t role, const char *case_name)
{
    twfSetCase(case_name);

    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t              *l  = fixtureCreateInitializedLine(&fixture);
    httpserver_lstate_t *ls = lineGetState(l, fixture.http);
    ls->split_role          = role;
    ls->service_started     = role == kHttpServerSplitRoleNone;

    fixtureInitializeNextForMain(&fixture, l);
    const uint32_t initial_refc = twfLineRefCount(l);

    tunnelHoldPressure(fixture.prev, l, false);
    twfRequire(tunnelConsumerPaused(fixture.next, l, false), "single service missed wire pressure");
    tunnelReleaseDownstreamInput(fixture.prev, l);
    twfRequire(! tunnelConsumerPaused(fixture.next, l, false), "single service retained wire pressure");
    requireNoNextCallbacks(&fixture.next_capture, "pressure triggered a service callback");
    requireLineUnchanged(l, initial_refc, "an initialized HttpServer callback changed its line");

    fixtureDestroyInitializedLine(&fixture, l);
    fixtureTeardown(&fixture);
}

static void caseFinishedNextSuppressesBackpressure(void)
{
    twfSetCase("HttpServer split next-finished backpressure suppression");

    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);

    line_t              *download = fixtureCreateInitializedLine(&fixture);
    line_t              *main     = fixtureCreateMain(&fixture);
    httpserver_lstate_t *dls      = lineGetState(download, fixture.http);
    httpserver_lstate_t *mls      = lineGetState(main, fixture.http);
    dls->split_role               = kHttpServerSplitRoleDownload;
    dls->split_close              = kHttpServerSplitCloseFinish;
    dls->next_finished            = true;
    mls->split_role               = kHttpServerSplitRoleMain;

    fixtureInitializeNextForMain(&fixture, main);
    const uint32_t download_refc = twfLineRefCount(download);
    const uint32_t main_refc     = twfLineRefCount(main);

    tunnelHoldPressure(fixture.prev, download, false);
    tunnelReleaseDownstreamInput(fixture.prev, download);

    requireNoNextCallbacks(&fixture.next_capture, "next_finished did not suppress split backpressure reflection");
    requireLineUnchanged(download, download_refc, "next_finished backpressure changed its transport line");
    requireLineUnchanged(main, main_refc, "next_finished backpressure changed its main line");

    fixtureDestroyInitializedLine(&fixture, download);
    fixtureDestroyInitializedLine(&fixture, main);
    fixtureTeardown(&fixture);
}

static uint32_t  waiting_bytes;
static uint32_t  waiting_depth;
static uint32_t  waiting_max_depth;
static uint32_t  waiting_nested_after;
static uint32_t  waiting_nested_length;
static bool      waiting_inject;
static tunnel_t *waiting_http;
static line_t   *waiting_upload;
static input_result_t waitingBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++waiting_depth;
    waiting_max_depth = max(waiting_max_depth, waiting_depth);
    for (uint32_t i = 0; i < sbufGetLength(buf); ++i)
    {
        uint32_t position = waiting_bytes + i;
        bool     nested   = position >= waiting_nested_after && position - waiting_nested_after < waiting_nested_length;
        twfRequire(sbufGetMutablePtr(buf)[i] == (nested ? 'r' : 'q'), "split waiting payload changed or reordered");
    }
    waiting_bytes += sbufGetLength(buf);
    lineReuseBuffer(l, buf);
    if (waiting_inject)
    {
        waiting_inject = false;
        sbuf_t *nested = bufferpoolGetBestFit(lineGetBufferPool(waiting_upload), waiting_nested_length, 0);
        sbufSetLength(nested, waiting_nested_length);
        memorySet(sbufGetMutablePtr(nested), 'r', waiting_nested_length);
        tunnelUpstreamPayload(waiting_http, waiting_upload, nested);
    }
    --waiting_depth;
    return kInputReady;
}
static void caseWaitingBoundary(uint32_t large, uint32_t length, bool append, bool bypass, bool complete_tail)
{
    g_pool_size = large;
    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);
    httpserver_tstate_t *ts             = tunnelGetState(fixture.http);
    ts->h1_transport_mode               = kHttpH1TransportSplit;
    ts->split_upload_method             = (char *) "POST";
    ts->split_download_method           = (char *) "GET";
    ts->split_upload_path               = (char *) "/upload";
    ts->split_download_path             = (char *) "/download";
    ts->split_id_name                   = (char *) "id";
    ts->split_direction_name            = (char *) "direction";
    ts->split_upload_value              = (char *) "upload";
    ts->split_download_value            = (char *) "download";
    ts->status_code                     = 200;
    ts->no_split_upload_buffering_limit = bypass;
    ts->split_upload_map                = hmap_httpserver_split_t_init();
    ts->split_download_map              = hmap_httpserver_split_t_init();
    mutexInit(&ts->split_upload_map_mutex);
    mutexInit(&ts->split_download_map_mutex);
    ts->split_maps_initialized = true;
    fixture.prev->fnFinishD    = recordOwnedTransportFinish;
    fixture.next->fnPayloadU = waitingBody;
    fixture.next->fnFinishU    = callbackCaptureFinish;
    if (complete_tail)
        fixture.next->fnInitU = callbackCaptureReferencedInit;
    line_t *upload = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    const uint64_t limit = httpserverSplitWaitingLimit(upload);
    sbuf_t        *data  = bufferpoolGetLargeBuffer(fixture.env.pool);
    data                 = sbufReserveSpace(data, length + 256);
    int header           = stringNPrintf((char *) sbufGetMutablePtr(data),
                               256,
                               "POST /upload?id=seven HTTP/1.1\r\nHost: example.test\r\nContent-Length: %u\r\n\r\n",
                               complete_tail ? 1 : length + 1);
    memorySet(sbufGetMutablePtr(data) + header, 'q', length);
    sbufSetLength(data, header + length);
    if (append)
    {
        sbuf_t *prefix = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufMoveTo(prefix, data, header);
        tunnelUpstreamPayload(fixture.http, upload, prefix);
    }
    tunnelUpstreamPayload(fixture.http, upload, data);
    if (length > limit && ! bypass)
    {
        twfRequire(fixture.prev_trace.prev_finish == 1, "split waiting overflow survived");
        twfRequireLineStateZeroed(upload, fixture.http, "split overflow retained state");
    }
    else
    {
        twfRequire(fixture.prev_trace.prev_finish == 0, "split valid header/body delivery closed");
        line_t *download = createObservedTransport(&fixture);
        tunnelUpstreamInit(fixture.http, download);
        const char *request = "GET /download?id=seven HTTP/1.1\r\nHost: example.test\r\n\r\n";
        sbuf_t     *peer    = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufWrite(peer, request, strlen(request));
        sbufSetLength(peer, strlen(request));
        waiting_bytes = 0;
        tunnelUpstreamPayload(fixture.http, download, peer);
        httpTestSettle(fixture.env.loop);
        twfRequire(waiting_bytes == (complete_tail ? 1 : length), "split partner arrival lost waiting data");
        httpserver_lstate_t *upload_ls = lineGetState(upload, fixture.http);
        line_t              *main_line = fixture.next_capture.lines[0];
        twfRequire(main_line != NULL, "split pair has no main line");
        if (complete_tail)
        {
            twfRequire(! lineIsAlive(main_line), "request completion retained the owned service line");
            twfReleaseObservedLine(main_line);
            twfRequire(upload_ls->h1_request_finished, "pairing did not complete the short waiting body");
            twfRequire(! httpReceiveCanResume(&upload_ls->receive) &&
                           ! tunnelInputHasItem(fixture.http, upload, true) && ! lineInputCost(upload, true).charge,
                       "pairing retained a large suffix beyond the completed request");
            finishOwnedTransport(fixture.prev, upload);
            twfRequire(! lineIsAlive(upload) && lineIsAlive(download), "completed upload did not retire independently");
            twfRequire(fixture.prev_trace.prev_finish == 0, "completed upload closed its surviving download");
            twfRequireEqualText(fixture.next_capture.events, "IF", "completed request repeated service Finish");
        }
        else
        {
            finishServiceFromNext(fixture.next, main_line);
        }
        dispatchSplitClose(&fixture);
        twfRequireLineStateZeroed(download, fixture.http, "split download retained state");
        releaseClosedTransport(download);
    }
    releaseClosedTransport(upload);
    twfRequire(hmap_httpserver_split_t_size(&ts->split_upload_map) == 0 &&
                   hmap_httpserver_split_t_size(&ts->split_download_map) == 0,
               "retained a matched or departed split half");
    hmap_httpserver_split_t_drop(&ts->split_upload_map);
    hmap_httpserver_split_t_drop(&ts->split_download_map);
    mutexDestroy(&ts->split_upload_map_mutex);
    mutexDestroy(&ts->split_download_map_mutex);
    fixtureTeardown(&fixture);
    g_pool_size = kTestLargeBufferSize;
}

static void fixtureSetupSplitPairing(httpserver_split_callback_fixture_t *fixture)
{
    fixtureSetup(fixture);
    httpserver_tstate_t *ts   = tunnelGetState(fixture->http);
    ts->h1_transport_mode     = kHttpH1TransportSplit;
    ts->split_upload_method   = (char *) "POST";
    ts->split_download_method = (char *) "GET";
    ts->split_upload_path     = (char *) "/upload";
    ts->split_download_path   = (char *) "/download";
    ts->split_id_name         = (char *) "id";
    ts->split_direction_name  = (char *) "direction";
    ts->split_upload_value    = (char *) "upload";
    ts->split_download_value  = (char *) "download";
    ts->status_code           = 200;
    ts->split_upload_map      = hmap_httpserver_split_t_init();
    ts->split_download_map    = hmap_httpserver_split_t_init();
    mutexInit(&ts->split_upload_map_mutex);
    mutexInit(&ts->split_download_map_mutex);
    ts->split_maps_initialized = true;
}

static void fixtureTeardownSplitPairing(httpserver_split_callback_fixture_t *fixture)
{
    httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    twfRequire(hmap_httpserver_split_t_size(&ts->split_upload_map) == 0 &&
                   hmap_httpserver_split_t_size(&ts->split_download_map) == 0,
               "retained a matched or departed split half");
    hmap_httpserver_split_t_drop(&ts->split_upload_map);
    hmap_httpserver_split_t_drop(&ts->split_download_map);
    mutexDestroy(&ts->split_upload_map_mutex);
    mutexDestroy(&ts->split_download_map_mutex);
    fixtureTeardown(fixture);
}

typedef enum
{
    kNoInitSignal,
    kInitPause,
    kInitResume
} split_init_signal_t;
static split_init_signal_t signal_during_main_init;

static void signalDuringSplitInit(tunnel_t *t, line_t *main)
{
    callbackCaptureInit(t, main);
    if (signal_during_main_init != kNoInitSignal)
    {
        httpserver_lstate_t *ls = lineGetState(main, t->prev);
        if (signal_during_main_init == kInitPause)
            tunnelHoldPressure(t->prev->prev, ls->split_download_line, false);
        else
            tunnelReleaseDownstreamInput(t->prev->prev, ls->split_download_line);
    }
}

static input_result_t captureSplitBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    callbackCaptureRecord(t, l, 'B');
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void finishHeldService(tunnel_t *t, line_t *main)
{
    callbackCaptureInit(t, main);
    twfRequire(tunnelConsumerPaused(t, main, false), "paired download did not hold the service at Init");
    finishServiceFromNext(t, main);
}

static input_result_t finishAfterNestedReply(tunnel_t *t, line_t *main, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == '!', "unexpected service close marker");
    lineReuseBuffer(main, buf);
    finishServiceFromNext(t, main);
    return kInputReady;
}

static void submitSplitBytes(tunnel_t *t, line_t *l, const char *request, size_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), length, 0);
    sbufWrite(buf, request, length);
    sbufSetLength(buf, length);
    tunnelUpstreamPayload(t, l, buf);
}

static void submitSplitRequest(tunnel_t *t, line_t *l, const char *request)
{
    submitSplitBytes(t, l, request, strlen(request));
}

static input_result_t checkBinaryBody(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(sbufGetLength(buf) == 2 && memcmp(sbufGetRawPtr(buf), "\0\xff", 2) == 0,
               "split upload changed the binary body");
    callbackCaptureRecord(t, l, 'B');
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void caseSplitFraming(const char *wire, size_t length, size_t split, request_result_t result)
{
    twfSetCase("HTTP split validates all framing fields before pairing");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD       = recordOwnedTransportFinish;
    fixture.next->fnPayloadU      = checkBinaryBody;
    fixture.next->fnFinishU       = callbackCaptureFinish;
    httpserver_tstate_t *ts       = tunnelGetState(fixture.http);
    line_t              *download = createObservedTransport(&fixture);
    line_t              *upload   = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, download);
    tunnelUpstreamInit(fixture.http, upload);
    submitSplitRequest(fixture.http, download, "GET /download?id=pair HTTP/1.1\r\nHost: unit.test\r\n\r\n");
    if (split != 0)
    {
        submitSplitBytes(fixture.http, upload, wire, split);
        requireNoNextCallbacks(&fixture.next_capture, "split paired an incomplete header");
        twfRequire(lineIsAlive(upload), "split closed an incomplete request");
    }
    uint8_t bytes[128]                  = {0};
    fixture.prev_trace.capture          = bytes;
    fixture.prev_trace.capture_capacity = sizeof(bytes);
    submitSplitBytes(fixture.http, upload, wire + split, length - split);
    if (result == kRejectRequest)
    {
        requireNoNextCallbacks(&fixture.next_capture, "invalid split framing reached the service");
        releaseClosedTransport(upload);
        twfRequire(stringStartsWith((const char *) bytes, "HTTP/1.1 400 "), "split omitted Bad Request");
        twfRequire(lineIsAlive(download) && hmap_httpserver_split_t_size(&ts->split_download_map) == 1 &&
                       hmap_httpserver_split_t_size(&ts->split_upload_map) == 0 &&
                       list_empty(&ts->split_workers[0].pending_close),
                   "rejected upload changed the waiting download or left pending work");
        finishOwnedTransport(fixture.prev, download);
    }
    else
    {
        if (result == kMaxLengthRequest)
        {
            twfRequireEqualText(fixture.next_capture.events, "IB", "maximum length upload completed early");
            const httpserver_lstate_t *ls = lineGetState(upload, fixture.http);
            twfRequire(ls->h1_body_remaining == INT64_MAX - 2, "split upload length was narrowed");
            finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
        }
        else
            twfRequireEqualText(fixture.next_capture.events,
                                result == kEmptyRequest ? "IF" : "IBF",
                                "valid split upload did not pair, deliver and finish exactly once");
        dispatchSplitClose(&fixture);
        releaseClosedTransport(upload);
    }
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

#include "http_split_finish_cases.h"

static void caseExpiredSplitHalf(bool upload)
{
    twfSetCase("a split transport cannot pair with an expired waiting half");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    const char *post    = "POST /upload?id=half HTTP/1.1\r\nContent-Length: 9\r\n\r\n";
    const char *get     = "GET /download?id=half HTTP/1.1\r\nHost: unit.test\r\n\r\n";
    line_t     *waiting = fixtureCreateInitializedLine(&fixture);
    line_t     *joining = fixtureCreateInitializedLine(&fixture);
    submitSplitRequest(fixture.http, waiting, upload ? post : get);
    // Keep an earlier delivery at the receiver so Finish cannot unpublish this half yet.
    tunnelHoldUpstreamInput(fixture.http, waiting);
    submitSplitRequest(fixture.http, waiting, "x");
    finishOwnedTransport(fixture.prev, waiting);
    twfRequire(waiting->close_item && ! lineRunnableEventCount(waiting), "split Finish was not parked");
    split_wait.now_us = waiting->close_deadline_ms * 1000;
    submitSplitRequest(fixture.http, joining, upload ? get : post);
    split_wait.now_us = 0;
    requireNoNextCallbacks(&fixture.next_capture, "opened a service for an expired split pair");
    twfRequire(waiting->aborting && ! lineIsAlive(joining), "pair rejection retained a transport");
    twfReleaseObservedLine(waiting);
    twfReleaseObservedLine(joining);
    fixtureTeardownSplitPairing(&fixture);
}

static void caseUnmatchedDeparture(bool upload, bool owner_timeout)
{
    twfSetCase("HttpServer duplicate half preserves the original through transport expiry or Stop");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD      = recordOwnedTransportFinish;
    httpserver_tstate_t *ts      = tunnelGetState(fixture.http);
    const char          *request = upload ? "POST /upload?id=half HTTP/1.1\r\nContent-Length: 9\r\n\r\nfirst"
                                          : "GET /download?id=half HTTP/1.1\r\nHost: unit.test\r\n\r\n";
    line_t              *waiting = fixtureCreateInitializedLine(&fixture);
    submitSplitRequest(fixture.http, waiting, request);
    line_t *duplicate = fixtureCreateInitializedLine(&fixture);
    submitSplitRequest(fixture.http, duplicate, request);
    twfReleaseObservedLine(duplicate);
    requireNoNextCallbacks(&fixture.next_capture, "unmatched request reached a service");
    twfRequire(hmap_httpserver_split_t_size(&ts->split_upload_map) == (upload ? 1 : 0) &&
                   hmap_httpserver_split_t_size(&ts->split_download_map) == (upload ? 0 : 1) &&
                   lineCanStartWork(waiting, fixture.http),
               "duplicate displaced the waiting half");

    /* Timeout belongs to the transport. Its terminal callback is independent
     * of the HTTP worker's own inventory drain. */
    if (owner_timeout)
        finishOwnedTransport(fixture.prev, waiting);
    else
        httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleProcessShutdown());
    twfRequireEqualU32(fixture.prev_trace.prev_finish, 1, "wrong Finish path on unmatched close");
    twfReleaseObservedLine(waiting);
    fixtureTeardownSplitPairing(&fixture);
}

static void caseSplitHeaderBytes(void)
{
    twfSetCase("HttpServer validates the complete split header before pairing");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD  = recordOwnedTransportFinish;
    fixture.next->fnPayloadU = captureSplitBody;
    httpserver_tstate_t *ts  = tunnelGetState(fixture.http);
    ts->split_id_placement   = kHttpSplitPlacementHeader;

    /* A binary body can start with zero in the same delivery as the header. */
    line_t *upload = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    static const char up[] = "POST /upload HTTP/1.1\r\nHost: example.test\r\nid: pair\r\nContent-Length: 2\r\n\r\n\0";
    submitSplitBytes(fixture.http, upload, up, sizeof(up) - 1);
    twfRequire(lineIsAlive(upload), "split header validation included the binary body");

    line_t *interrupted = fixtureCreateInitializedLine(&fixture);
    submitSplitRequest(fixture.http, interrupted, "GET /download HTTP/1.1\r\nid: pair\r\n");
    finishOwnedTransport(fixture.prev, interrupted);
    twfRequire(interrupted->aborting && ! lineInputCost(interrupted, true).charge && lineIsAlive(upload),
               "truncated split header completed normally or displaced a waiting upload");
    releaseClosedTransport(interrupted);

    line_t *invalid = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, invalid);
    static const char bad[] = "GET /download HTTP/1.1\r\nHost: example.test\r\nid: pair\r\nX-Note: a\0b\r\n\r\n";
    submitSplitBytes(fixture.http, invalid, bad, sizeof(bad) - 1);
    requireNoNextCallbacks(&fixture.next_capture, "split published a pair before validating all fields");
    releaseClosedTransport(invalid);
    twfRequire(lineIsAlive(upload), "invalid split header closed the waiting upload");

    invalid = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, invalid);
    submitSplitRequest(
        fixture.http, invalid, "GET /download HTTP/1.1\r\nid: pair\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n");
    requireNoNextCallbacks(&fixture.next_capture, "conflicting download lengths consumed the waiting upload");
    releaseClosedTransport(invalid);

    line_t *download = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, download);
    static const char down[] = "GET /download HTTP/1.1\r\nHost: example.test\r\nX-Note:\r\nid: pair\r\n\r\n";
    submitSplitBytes(fixture.http, download, down, sizeof(down) - 1);
    twfRequireEqualText(fixture.next_capture.events, "IB", "empty field hid the pairing ID or lost the upload body");
    finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
    dispatchSplitClose(&fixture);
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static void caseSplitLongTarget(void)
{
    twfSetCase("HttpServer matches a split query ID after a long path");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD  = recordOwnedTransportFinish;
    fixture.next->fnPayloadU = captureSplitBody;
    httpserver_tstate_t *ts  = tunnelGetState(fixture.http);
    char                 path[2048];
    memorySet(path, 'x', sizeof(path));
    path[0]                = '/';
    path[sizeof(path) - 1] = '\0';
    ts->split_upload_path  = path;

    line_t *upload   = createObservedTransport(&fixture);
    line_t *download = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    tunnelUpstreamInit(fixture.http, download);
    char      request[kTestLargeBufferSize];
    const int length = snprintf(
        request, sizeof(request), "POST %s?id=pair HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\nq", path);
    twfRequire(length > 0 && (size_t) length < sizeof(request), "split fixture request overflow");
    submitSplitRequest(fixture.http, upload, request);
    submitSplitRequest(fixture.http, download, "GET /download?id=pair HTTP/1.1\r\nHost: example.test\r\n\r\n");
    twfRequireEqualText(fixture.next_capture.events, "IB", "long split request lost its pairing ID or body");
    finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
    dispatchSplitClose(&fixture);
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static line_t *submitSplitId(httpserver_split_callback_fixture_t *fixture, bool upload, const char *id)
{
    const httpserver_tstate_t *ts = tunnelGetState(fixture->http);
    char                       request[kTestLargeBufferSize];
    const char                *path = upload ? "POST /upload" : "GET /download";
    const char                *body = upload ? "Content-Length: 9\r\n" : "";
    int                        length;
    switch (ts->split_id_placement)
    {
    case kHttpSplitPlacementQuery:
        length = snprintf(request, sizeof(request), "%s?id=%s&more=1 HTTP/1.1\r\n%s\r\n", path, id, body);
        break;
    case kHttpSplitPlacementHeader:
        length = snprintf(request, sizeof(request), "%s HTTP/1.1\r\nID: \t%s \t\r\n%s\r\n", path, id, body);
        break;
    case kHttpSplitPlacementCookie:
        length = snprintf(request, sizeof(request), "%s HTTP/1.1\r\nCookie: a=1; id=%s; b=2\r\n%s\r\n", path, id, body);
        break;
    case kHttpSplitPlacementPath:
        length = snprintf(request, sizeof(request), "%s/%s.bin HTTP/1.1\r\n%s\r\n", path, id, body);
        break;
    default:
        twfRequire(false, "unknown split placement");
        return NULL;
    }
    twfRequire(length > 0 && (size_t) length < sizeof(request), "split ID request overflow");
    line_t *line = fixtureCreateInitializedLine(fixture);
    submitSplitBytes(fixture->http, line, request, (size_t) length);
    return line;
}

static void caseSplitIdentifier(http_split_placement_t placement, bool upload_first)
{
    twfSetCase("HttpServer pairs only complete split identifiers in either arrival order");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    httpserver_tstate_t *ts = tunnelGetState(fixture.http);
    ts->split_id_placement  = placement;
    if (placement == kHttpSplitPlacementPath)
    {
        ts->split_upload_path   = (char *) "/upload/{id}.bin";
        ts->split_download_path = (char *) "/download/{id}.bin";
    }

    // Both IDs extend past the old field and cookie buffers. The difference
    // is a single byte in one order and the length in the other.
    char id[1202];
    memorySet(id, 'a', sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    line_t *first      = submitSplitId(&fixture, upload_first, id);
    id[sizeof(id) - 2] = upload_first ? 'A' : '\0';
    line_t *other      = submitSplitId(&fixture, ! upload_first, id);
    requireNoNextCallbacks(&fixture.next_capture, "different split IDs were paired by their common prefix");
    twfRequire(hmap_httpserver_split_t_size(&ts->split_upload_map) == 1 &&
                   hmap_httpserver_split_t_size(&ts->split_download_map) == 1,
               "different split IDs did not retain both waiting halves");
    const httpserver_lstate_t *first_ls = lineGetState(first, fixture.http);
    const httpserver_lstate_t *other_ls = lineGetState(other, fixture.http);
    twfRequire(! httpserverSplitIdEqual(&first_ls->split_waiting_id, &other_ls->split_waiting_id),
               "split key equality ignored the full length or the last byte");
    id[sizeof(id) - 2] = 'a';
    line_t *match      = submitSplitId(&fixture, ! upload_first, id);
    twfRequireEqualText(fixture.next_capture.events, "I", "an exact split ID did not start one service");
    const httpserver_lstate_t *main = lineGetState(fixture.next_capture.lines[0], fixture.http);
    twfRequire(main->split_upload_line == (upload_first ? first : match) &&
                   main->split_download_line == (upload_first ? match : first),
               "split service used the wrong half");
    finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
    dispatchSplitClose(&fixture);
    twfRequire(lineCanStartWork(other, fixture.http), "matched pair cleanup displaced another waiting half");
    finishOwnedTransport(fixture.prev, other);
    releaseClosedTransport(other);
    releaseClosedTransport(first);
    releaseClosedTransport(match);
    fixtureTeardownSplitPairing(&fixture);
}

static void caseSplitPathTemplates(bool download_first)
{
    twfSetCase("HttpServer pairs substituted split paths and consumes the complete literal suffix");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD       = recordOwnedTransportFinish;
    fixture.next->fnPayloadU      = captureSplitBody;
    httpserver_tstate_t *ts       = tunnelGetState(fixture.http);
    ts->split_download_method     = ts->split_upload_method;
    ts->split_upload_path         = (char *) "/ww/{direction}/{token}/{cache}/{id}.bin";
    ts->split_download_path       = (char *) "/ww/{id}/{direction}/{cache}/{token}.bin";
    ts->split_id_placement        = kHttpSplitPlacementPath;
    ts->split_direction_placement = kHttpSplitPlacementPath;
    ts->split_token_placement     = kHttpSplitPlacementPath;
    ts->split_token               = (char *) "key";

    const char *invalid[] = {"POST /ww/upload/key/123/pair.txt HTTP/1.1\r\n\r\n",
                             "POST /ww/upload/key/123/pair.bin.extra HTTP/1.1\r\n\r\n",
                             "POST /ww/upload/key/123/.bin HTTP/1.1\r\n\r\n",
                             "POST /ww/upload/wrong/123/pair.bin HTTP/1.1\r\n\r\n",
                             "POST /ww/wrong/key/123/pair.bin HTTP/1.1\r\n\r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
    {
        line_t *line = createObservedTransport(&fixture);
        tunnelUpstreamInit(fixture.http, line);
        submitSplitRequest(fixture.http, line, invalid[i]);
        releaseClosedTransport(line);
    }

    line_t *upload   = createObservedTransport(&fixture);
    line_t *download = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    tunnelUpstreamInit(fixture.http, download);
    const char *up =
        "POST /ww/upload/key/123/pair.bin?cb=u HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\nq";
    const char *down = "POST /ww/pair/download/456/key.bin?cb=d HTTP/1.1\r\nHost: example.test\r\n\r\n";
    submitSplitRequest(fixture.http, download_first ? download : upload, download_first ? down : up);
    requireNoNextCallbacks(&fixture.next_capture, "split published a single half");
    const httpserver_lstate_t *waiting = lineGetState(download_first ? download : upload, fixture.http);
    twfRequire(waiting->split_waiting_id.length == 4 && memcmp(waiting->split_waiting_id.data, "pair", 4) == 0,
               "split ID included a delimiter, suffix or query");
    submitSplitRequest(fixture.http, download_first ? upload : download, download_first ? up : down);
    twfRequireEqualText(fixture.next_capture.events, "IB", "split templates lost the paired body");
    httpserver_lstate_t *ls = lineGetState(upload, fixture.http);
    twfRequire(! waiting->split_waiting_id.data, "paired half retained a borrowed split ID");

    finishServiceFromNext(fixture.next, ls->split_main_line);
    dispatchSplitClose(&fixture);
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

typedef struct split_close_capture_s
{
    line_t  *upload;
    line_t  *download;
    unsigned upload_finishes;
    unsigned download_finishes;
    bool     originating_close;
    bool     close_on_output;
} split_close_capture_t;

static split_close_capture_t *split_close_capture;

static void captureTransportFinish(tunnel_t *t, line_t *l)
{
    split_close_capture_t *capture = split_close_capture;
    twfRequire(! capture->originating_close, "transport Finish nested in the original close");
    if (l == capture->upload)
        ++capture->upload_finishes;
    else
    {
        twfRequire(l == capture->download, "transport Finish used an uninitialized line");
        ++capture->download_finishes;
    }
    recordOwnedTransportFinish(t, l);
}

static input_result_t captureFinalOutput(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                *buf     = inputTake(input);
    split_close_capture_t *capture = split_close_capture;
    twfRequire(l == capture->download, "final response used the wrong transport");
    twfRequire(! capture->originating_close, "final response nested in the original close");
    twfRequire(sbufGetLength(buf) == 5 && memcmp(sbufGetRawPtr(buf), "0\r\n\r\n", 5) == 0,
               "download did not end with one HTTP/1 terminator");
    twfRecordPrevPayload(t, l, buf);
    if (capture->close_on_output)
        finishOwnedTransport(t, l);
    return kInputReady;
}

static const char kIncompleteUploadRequest[] =
    "POST /upload?id=close HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4\r\n\r\n";

static line_t *setupSplitClose(httpserver_split_callback_fixture_t *fixture, split_close_capture_t *capture,
                               const char *upload_request)
{
    fixtureSetupSplitPairing(fixture);
    fixture->next->fnInitU = callbackCaptureReferencedInit;
    fixture->next->fnFinishU = callbackCaptureFinish;
    fixture->prev->fnFinishD = captureTransportFinish;
    split_close_capture    = capture;
    capture->upload        = createObservedTransport(fixture);
    capture->download      = createObservedTransport(fixture);
    tunnelUpstreamInit(fixture->http, capture->upload);
    tunnelUpstreamInit(fixture->http, capture->download);
    submitSplitRequest(fixture->http, capture->upload, upload_request);
    submitSplitRequest(
        fixture->http, capture->download, "GET /download?id=close HTTP/1.1\r\nHost: example.test\r\n\r\n");
    line_t *main = fixture->next_capture.lines[0];
    twfRequire(main != NULL, "split close fixture did not pair");
    return main;
}

static void teardownSplitClose(httpserver_split_callback_fixture_t *fixture, line_t *main)
{
    twfRequire(! lineIsAlive(main) && ! lineIsAlive(split_close_capture->upload) &&
                   ! lineIsAlive(split_close_capture->download),
               "split close left an owned line alive");
    twfReleaseObservedLine(main);
    twfRequireLineStateZeroed(split_close_capture->upload, fixture->http, "split upload retained HTTP state");
    twfRequireLineStateZeroed(split_close_capture->download, fixture->http, "split download retained HTTP state");
    twfReleaseObservedLine(split_close_capture->upload);
    twfReleaseObservedLine(split_close_capture->download);
    split_close_capture = NULL;
    fixtureTeardownSplitPairing(fixture);
}

static input_result_t pauseDuringFinalHeaders(tunnel_t *prev, line_t *download, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, download, buf);
    prev->fnPayloadD = captureFinalOutput;
    for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
        tunnelNextUpstreamPayload(prev, download, bufferpoolGetSmallBuffer(lineGetBufferPool(download)));
    tunnelHoldPressure(prev, download, false);
    return kInputReady;
}

static void caseFinalHeadersYield(void)
{
    twfSetCase("HttpServer split upload Finish follows queued final download output");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    fixture.prev->fnPayloadD                    = pauseDuringFinalHeaders;
    finishServiceFromNext(fixture.next, main);
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0 && lineRunnableEventCount(capture.download) != 0,
               "download output did not cross a worker yield");
    twfRequireEqualText(fixture.prev_trace.seq, "p", "upload Finish overtook the final download chunk");
    httpTestSettle(fixture.env.loop);
    twfRequire(lineIsAlive(capture.upload) && tunnelFinishIsDeferred(fixture.http, capture.download),
               "a Paused response closed its companion");
    tunnelReleaseDownstreamInput(fixture.prev, capture.download);
    dispatchSplitClose(&fixture);
    twfRequireEqualText(fixture.prev_trace.seq, "ppff", "split final response and closes did not settle in order");
    teardownSplitClose(&fixture, main);
}

/* The reply is already in flight as the transport stops reading.
 * Its pressure notification will reach the service after this byte. */
static void submitInFlightResponse(httpserver_split_callback_fixture_t *fixture, line_t *main, line_t *download,
                                   sbuf_t *buf)
{
    wloopEnterOperation();
    tunnelHoldDownstreamInput(fixture->prev, download);
    tunnelPrevDownstreamPayload(fixture->next, main, buf);
    wloopLeaveOperation(fixture->env.loop);
}

static void caseSplitRefusedResponse(void)
{
    twfSetCase("HttpServer split refused response aborts each attached line");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    sbuf_t *response = httpTestChargedBuffer(kHttpServerPendingCharge + kSbufAllocationAlignment);
    sbufSetLength(response, 1);
    sbufWrite(response, "X", 1);
    submitInFlightResponse(&fixture, main, capture.download, response);
    twfRequire(main->aborting && capture.upload->aborting && capture.download->aborting && ! capture.upload_finishes &&
                   ! capture.download_finishes && ! fixture.prev_trace.prev_payload,
               "refused split response allowed orderly completion");
    twfRequireEqualText(fixture.next_capture.events, "I", "refused split response finished its service");
    teardownSplitClose(&fixture, main);
}

static void caseMalformedPairedChunk(bool eof)
{
    twfSetCase("malformed chunk framing on a paired upload aborts the service");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(
        &fixture, &capture, "POST /upload?id=close HTTP/1.1\r\nHost: unit.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    fixture.next->fnPayloadU = captureSplitBody;
    submitSplitRequest(fixture.http, capture.upload, "1\r\nx\r\n");
    twfRequireEqualText(fixture.next_capture.events, "IB", "paired upload lost its successful prefix");
    if (eof)
        finishOwnedTransport(fixture.prev, capture.upload);
    else
        submitSplitRequest(fixture.http, capture.upload, "X\r\n");
    twfRequire(main->aborting && capture.upload->aborting && capture.download->aborting && ! capture.upload_finishes &&
                   ! capture.download_finishes,
               "invalid body framing allowed an orderly split close");
    twfRequireEqualText(fixture.next_capture.events, "IB", "invalid body framing completed an interrupted upload");
    teardownSplitClose(&fixture, main);
}

static void caseMalformedFirstChunk(bool download_first)
{
    twfSetCase("a malformed first chunk cancels paired Init and both transport legs");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD  = recordOwnedTransportFinish;
    fixture.next->fnPayloadU = captureSplitBody;
    line_t     *upload       = fixtureCreateInitializedLine(&fixture);
    line_t     *download     = fixtureCreateInitializedLine(&fixture);
    const char *request =
        "POST /upload?id=first HTTP/1.1\r\nHost: unit.test\r\nTransfer-Encoding: chunked\r\n\r\nX\r\n";
    const char *reply = "GET /download?id=first HTTP/1.1\r\nHost: unit.test\r\n\r\n";
    submitSplitRequest(fixture.http, download_first ? download : upload, download_first ? reply : request);
    submitSplitRequest(fixture.http, download_first ? upload : download, download_first ? request : reply);
    httpTestSettle(fixture.env.loop);
    requireNoNextCallbacks(&fixture.next_capture, "rejected first chunk reached the queued service");
    twfRequire(! lineIsAlive(upload) && ! lineIsAlive(download) && upload->aborting && download->aborting &&
                   ! fixture.prev_trace.prev_finish,
               "a malformed first chunk allowed an orderly split transport ending");
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static void caseSplitUploadEof(bool service_closed, bool truncated)
{
    twfSetCase("a split upload EOF waits for the accepted request cursor");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(
        &fixture, &capture, "POST /upload?id=close HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 1050000\r\n\r\n");
    fixture.next->fnPayloadU = waitingBody;
    waiting_bytes = waiting_nested_length = 0;
    waiting_inject                        = false;
    tunnelHoldUpstreamInput(fixture.next, main);
    const uint32_t length = truncated ? 1050000 - 3 : 1050000;
    sbuf_t        *body   = bufferpoolGetBestFit(fixture.env.pool, length, 64);
    sbufSetLength(body, length);
    memorySet(sbufGetMutablePtr(body), 'q', length);
    tunnelNextUpstreamPayload(fixture.prev, capture.upload, body);
    httpserver_lstate_t *wire = lineGetState(capture.upload, fixture.http);
    twfRequire(httpReceiveCanResume(&wire->receive) && ! waiting_bytes, "upload did not retain the unread suffix");
    finishOwnedTransport(fixture.prev, capture.upload);
    httpTestSettle(fixture.env.loop);
    twfRequire(tunnelFinishIsDeferred(fixture.http, capture.upload) && ! capture.download_finishes,
               "upload EOF passed a retained request");
    if (service_closed)
        finishServiceFromNext(fixture.next, main);
    else
        tunnelReleaseUpstreamInput(fixture.next, main);
    httpTestSettle(fixture.env.loop);
    dispatchSplitClose(&fixture);
    if (truncated)
    {
        twfRequire(main->aborting && capture.upload->aborting && capture.download->aborting &&
                       waiting_bytes == length && ! capture.upload_finishes && ! capture.download_finishes,
                   "short upload completed the service or its sibling");
        twfRequireEqualText(fixture.next_capture.events, "I", "short upload sent service Finish");
    }
    else
    {
        twfRequireEqualText(
            fixture.next_capture.events, service_closed ? "I" : "IF", "upload EOF lost or reflected service Finish");
        twfRequire(waiting_bytes == (service_closed ? 0 : length) && ! capture.upload_finishes &&
                       capture.download_finishes == 1,
                   "upload EOF lost request bytes or reflected Finish");
    }
    teardownSplitClose(&fixture, main);
}

static input_result_t nestedSplitResponse(tunnel_t *prev, line_t *download, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, download, buf);
    if (twfTrace(prev)->prev_payload != 1)
        return kInputReady;

    httpserver_lstate_t *ls     = lineGetState(download, prev->next);
    line_t              *main   = ls->split_main_line;
    sbuf_t              *nested = bufferpoolGetSmallBuffer(lineGetBufferPool(main));
    sbufSetLength(nested, 1);
    sbufWrite(nested, "B", 1);
    tunnelDownstreamPayload(prev->next, main, nested);
    /* Submit a service-side close after this reply. Neither may enter
     * during the active download callback. */
    sbuf_t *marker = bufferpoolGetSmallBuffer(lineGetBufferPool(main));
    sbufSetLength(marker, 1);
    sbufWrite(marker, "!", 1);
    tunnelUpstreamPayload(prev->next->next, main, marker);
    twfRequire(lineIsAlive(main), "nested callback ran the service inline");
    return kInputReady;
}

static void caseNestedSplitResponse(void)
{
    twfSetCase("HttpServer split orders direct and nested replies before the terminal chunk");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture   = {0};
    line_t                             *main      = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    uint8_t                             wire[256] = {0};
    fixture.prev_trace.capture                    = wire;
    fixture.prev_trace.capture_capacity           = sizeof(wire) - 1;
    fixture.prev->fnPayloadD                      = nestedSplitResponse;
    fixture.next->fnPayloadU                      = finishAfterNestedReply;
    sbuf_t *body                                  = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(body, 1);
    sbufWrite(body, "A", 1);
    tunnelPrevDownstreamPayload(fixture.next, main, body);
    dispatchSplitClose(&fixture);
    const char *separator = strstr((const char *) wire, "\r\n\r\n");
    twfRequire(separator != NULL, "split response omitted headers");
    twfRequireEqualText(separator + 4,
                        "1\r\nA\r\n1\r\nB\r\n0\r\n\r\n",
                        "nested split response changed header, body or final chunk ordering");
    teardownSplitClose(&fixture, main);
}

static void caseServiceFinishesSplit(bool close_on_output, bool download_closes_first)
{
    twfSetCase("HttpServer split settles its service line before the final download write");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {.close_on_output = close_on_output};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    sbuf_t                             *tail    = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufWrite(tail, "tail", 4);
    sbufSetLength(tail, 4);
    tunnelPrevDownstreamPayload(fixture.next, main, tail);
    twfRequireEqualText(fixture.prev_trace.seq, "pp", "response headers or tail did not precede the close");

    fixture.prev->fnPayloadD  = captureFinalOutput;
    capture.originating_close = true;
    tunnelCloseFrom(fixture.next, main);
    capture.originating_close = false;
    twfRequire(! lineIsAlive(main), "owned service line survived its Finish callback");
    twfRequireLineStateZeroed(main, fixture.http, "owned service line retained split state");
    twfRequireEqualText(fixture.prev_trace.seq, "pp", "service Finish delivered sibling work inline");
    if (download_closes_first)
        finishOwnedTransport(fixture.prev, capture.download);
    dispatchSplitClose(&fixture);

    twfRequireEqualText(fixture.next_capture.events, "I", "service received a reflected Finish");
    twfRequireEqualText(fixture.prev_trace.seq,
                        download_closes_first ? "pp" : (close_on_output ? "ppp" : "pppff"),
                        "final response and transport Finish order was incorrect");
    const bool success = ! close_on_output && ! download_closes_first;
    twfRequire(capture.upload_finishes == success && capture.download_finishes == success &&
                   capture.upload->aborting == ! success,
               "transport finished the wrong direction or finished twice");
    teardownSplitClose(&fixture, main);
}

static void caseSplitCloseDuringShutdown(bool server_stops_first, bool timer_refused)
{
    twfSetCase("HttpServer split shutdown settles deferred close in either owner order");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    if (timer_refused || server_stops_first)
    {
        twfRequire(wloopRequestQuiesce(fixture.env.loop), "could not request test-loop quiescence");
        wloopBeginQuiesce(fixture.env.loop);
    }
    if (! server_stops_first)
    {
        capture.originating_close = true;
        finishOwnedTransport(fixture.prev, capture.download);
        capture.originating_close = false;
        twfRequire(lineIsAlive(main) == ! timer_refused && capture.upload_finishes == 0,
                   "late download Finish survived effective quiescence or notified a canceled transport");
        httpserver_tstate_t *ts = tunnelGetState(fixture.http);
        twfRequire(wloopDeferPending(&ts->split_workers[0].close_deferred) == ! timer_refused &&
                       twfComponentTimers(fixture.env.loop) == 0,
                   "unexpected split continuation admission result");
        if (! timer_refused)
        {
            twfRequire(wloopRequestQuiesce(fixture.env.loop), "could not request shutdown");
            tunnelHoldPressure(fixture.next, main, true);
            tunnelReleaseUpstreamInput(fixture.next, main);
            twfRequireEqualText(fixture.prev_trace.seq, "", "retired main mapped control to a detached upload");
            finishOwnedTransport(fixture.prev, capture.upload);
        }
    }
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(fixture.env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    httpserverSplitWorkerStop(fixture.http, 0, wwLifecycleProcessShutdown());

    twfRequireEqualText(fixture.next_capture.events, "I", "shutdown reported a canceled service as complete");
    requireCallbacksOnLine(&fixture.next_capture, main, "shutdown used the wrong service line");
    twfRequire(! capture.upload_finishes && ! capture.download_finishes && main->aborting,
               "shutdown failed to cancel active service work");
    teardownSplitClose(&fixture, main);
}

static void casePausedDownloadLeaves(void)
{
    twfSetCase("HttpServer split withdraws download pressure before orderly transport loss");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {.originating_close = true};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    tunnelHoldPressure(fixture.prev, capture.download, false);
    twfRequire(tunnelConsumerPaused(fixture.next, main, false), "download did not hold the service");
    finishOwnedTransport(fixture.prev, capture.download);
    capture.originating_close = false;
    dispatchSplitClose(&fixture);
    twfRequire(! capture.download->aborting && ! main->aborting && ! capture.upload->aborting &&
                   capture.upload_finishes == 1 && ! capture.download_finishes,
               "withdrawal on a closed download aborted the remaining split lines");
    twfRequireEqualText(fixture.next_capture.events, "IF", "download loss did not release and finish the service");
    teardownSplitClose(&fixture, main);
}

static void caseTransportFinishThenServiceFinish(void)
{
    twfSetCase("HttpServer split settles an independently finished service before deferred transport close");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {.originating_close = true};
    line_t                             *main    = setupSplitClose(&fixture, &capture, kIncompleteUploadRequest);
    finishOwnedTransport(fixture.prev, capture.download);
    twfRequire(lineIsAlive(main), "transport Finish nested service Finish");
    tunnelCloseFrom(fixture.next, main);
    capture.originating_close = false;
    twfRequire(! lineIsAlive(main), "service owner's Finish did not settle the pending close");
    twfRequireEqualText(fixture.prev_trace.seq, "", "transport notification escaped either originating close");
    dispatchSplitClose(&fixture);
    twfRequireEqualText(fixture.next_capture.events, "I", "deferred close reflected Finish to the service");
    twfRequire(capture.upload_finishes == 1 && capture.download_finishes == 0,
               "deferred close did not finish the one open transport direction");
    teardownSplitClose(&fixture, main);
}

static void caseInBandRequestClosesService(bool chunked)
{
    twfSetCase("HttpServer split upload body end closes its owned service line");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {.originating_close = true};
    const char                         *request =
        chunked ? "POST /upload?id=close HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                                        : "POST /upload?id=close HTTP/1.1\r\nHost: example.test\r\n\r\n";
    line_t *main = setupSplitClose(&fixture, &capture, request);
    if (chunked)
    {
        twfRequire(lineIsAlive(main), "split service closed before the upload's final chunk");
        submitSplitRequest(fixture.http, capture.upload, "0\r\n\r\n");
    }
    capture.originating_close = false;
    twfRequire(! lineIsAlive(main), "split service survived upload completion");
    twfRequireLineStateZeroed(main, fixture.http, "split service retained state after upload completion");
    twfRequireEqualText(fixture.next_capture.events, "IF", "upload completion did not send one service Finish");
    requireCallbacksOnLine(&fixture.next_capture, main, "upload completion notified the wrong service line");
    twfRequireEqualText(fixture.prev_trace.seq, "", "upload completion delivered transport work inline");
    finishOwnedTransport(fixture.prev, capture.upload);
    twfRequire(lineIsAlive(capture.download), "upload transport Finish closed its download too soon");

    uint8_t bytes[1024];
    fixture.prev_trace.capture          = bytes;
    fixture.prev_trace.capture_capacity = sizeof(bytes);
    dispatchSplitClose(&fixture);
    twfRequireEqualText(fixture.prev_trace.seq, "ppf", "download did not finish its response after upload retirement");
    twfRequire(fixture.prev_trace.capture_len > 5 &&
                   memcmp(bytes + fixture.prev_trace.capture_len - 5, "0\r\n\r\n", 5) == 0,
               "download response terminator was lost");
    twfRequire(capture.upload_finishes == 0 && capture.download_finishes == 1,
               "download completion renotified the uploaded request");
    teardownSplitClose(&fixture, main);
}

static void caseInBandEndWithParkedResponse(bool download_ends, bool expire)
{
    twfSetCase("a split upload end preserves earlier service bytes parked behind the download");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    line_t                             *main    = setupSplitClose(
        &fixture, &capture, "POST /upload?id=close HTTP/1.1\r\nHost: unit.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    uint8_t bytes[1024];
    fixture.prev_trace.capture          = bytes;
    fixture.prev_trace.capture_capacity = sizeof(bytes);
    for (char c = 'x'; c <= 'y'; ++c)
    {
        sbuf_t *buf = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufSetLength(buf, 1);
        sbufWrite(buf, &c, 1);
        if (c == 'x')
            submitInFlightResponse(&fixture, main, capture.download, buf);
        else
            tunnelPrevDownstreamPayload(fixture.next, main, buf);
    }
    twfRequire(tunnelInputGated(fixture.http, main, false) && lineQueuedPayloadCount(main, false) == 1,
               "response pressure did not park the second service byte");
    // The final chunk can already be in flight when the service stops reading.
    tunnelHoldPressure(fixture.next, main, true);
    twfRequire(tunnelConsumerPaused(fixture.prev, capture.upload, true), "service did not hold upload reads");
    submitSplitRequest(fixture.http, capture.upload, "0\r\n\r\n");
    twfRequire(lineIsAlive(main) && main->close_item && ! lineRunnableEventCount(main),
               "in-band completion passed the earlier response or left the worker spinning");
    // Sealing clears the service hold even while the response waits.
    twfRequire(! tunnelConsumerPaused(fixture.next, main, false), "request EOF failed to withdraw the service hold");
    twfRequire(! tunnelConsumerPaused(fixture.prev, capture.upload, true),
               "request EOF kept the completed upload paused behind a parked response");
    if (download_ends)
    {
        finishOwnedTransport(fixture.prev, capture.download);
        dispatchSplitClose(&fixture);
        twfRequire(! fixture.prev_trace.capture_len && capture.upload_finishes == 1 && ! capture.download_finishes,
                   "a departed download retained its response or received a reflected Finish");
        twfRequireEqualText(fixture.next_capture.events, "IF", "download loss stranded the sealed service");
        teardownSplitClose(&fixture, main);
        return;
    }
    if (expire)
        split_wait.now_us = main->close_deadline_ms * 1000;
    tunnelReleaseDownstreamInput(fixture.prev, capture.download);
    if (expire)
    {
        split_wait.now_us = 0;
        twfRequire(main->aborting && ! fixture.prev_trace.capture_len && ! capture.upload_finishes &&
                       ! capture.download_finishes,
                   "download resumed a response after the linked service deadline");
        teardownSplitClose(&fixture, main);
        return;
    }
    dispatchSplitClose(&fixture);
    static const char tail[] = "1\r\nx\r\n1\r\ny\r\n0\r\n\r\n";
    const size_t      length = fixture.prev_trace.capture_len;
    twfRequire(length >= sizeof(tail) - 1 && memcmp(bytes + length - (sizeof(tail) - 1), tail, sizeof(tail) - 1) == 0,
               "in-band completion truncated the response before the final chunk");
    twfRequireEqualText(fixture.next_capture.events, "IF", "service close repeated the release or skipped Finish");
    twfRequire(capture.upload_finishes == 1 && capture.download_finishes == 1, "the split transports did not settle");
    teardownSplitClose(&fixture, main);
}

static void checkSplitIngressAtInit(tunnel_t *next, line_t *main)
{
    callbackCaptureInit(next, main);
    httpserver_lstate_t     *ls     = lineGetState(main, next->prev);
    line_t                  *upload = ls->split_upload_line;
    const address_context_t *source = lineGetSourceAddressContext(upload);
    const address_context_t *src    = lineGetSourceAddressContext(main);
    const address_context_t *dest   = lineGetDestinationAddressContext(main);
    twfRequire(src->port == 8443 && main->routing_context.local_listener_port == 8443 &&
                   main->routing_context.peer_source_port == 4040,
               "split service Init lost the upload listener or peer port");
    twfRequire(addresscontextIsIp(src) && src->proto_tcp && ipAddrEqualsExact(&src->ip_address, &source->ip_address),
               "split service Init lost the upload source address");
    twfRequire(src->domain != NULL && src->domain != source->domain && ! src->domain_resolved,
               "split service Init lost independent observed name storage or its resolution marker");
    twfRequireEqualText(src->domain, "peer.example", "split service Init changed the observed source name");
    twfRequire(lineGetMark(main) != NULL && memcmp(lineGetMark(main), lineGetMark(upload), sizeof(line_mark_t)) == 0,
               "split service Init lost the upload line mark");
    const user_handle_t *user = lineGetCurrentUser(main);
    twfRequire(lineGetUserAuthCount(main) == 1 && user != NULL && user->generation == 3 && user->user_id == 42 &&
                   lineHasAuthenticatedUsername(main, "upload-user") &&
                   lineGetAuthenticatedUsername(main) != lineGetAuthenticatedUsername(upload),
               "split service Init did not inherit the upload user independently");
    twfRequire(addresscontextGetTransportOffer(dest) == kAddressContextTransportTcp && dest->port == 0 &&
                   ! addresscontextIsIp(dest),
               "split service inherited the transport destination");
}

static void caseSplitIngressContext(bool download_first)
{
    twfSetCase("HttpServer split uses the upload ingress for service routing in either arrival order");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD     = recordOwnedTransportFinish;
    fixture.next->fnInitU       = checkSplitIngressAtInit;
    line_t            *upload   = createObservedTransport(&fixture);
    line_t            *download = createObservedTransport(&fixture);
    address_context_t *source   = lineGetSourceAddressContext(upload);
    twfRequire(addresscontextSetIpAddressPortProtocol(source, "192.0.2.10", 8443, IP_PROTO_TCP) &&
                   addresscontextSetObservedDomain(source, (const uint8_t *) "peer.example", 12) &&
                   addresscontextSetIpAddressPortProtocol(
                       lineGetDestinationAddressContext(upload), "192.0.2.20", 443, IP_PROTO_TCP),
               "failed to initialize the upload address");
    source->domain_resolved                     = false;
    upload->routing_context.local_listener_port = 8443;
    upload->routing_context.peer_source_port    = 4040;
    const line_mark_t mark                      = {{0x12, 0x34}};
    lineSetMark(upload, &mark);
    const user_handle_t user = {.generation = 3, .user_id = 42};
    lineAddUser(upload, &user, "upload-user", NULL);
    lineAddAuthenticatedCredentials(download, "download-user", NULL);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(download), IP_PROTO_TCP);
    tunnelNextUpstreamInit(fixture.prev, upload);
    tunnelNextUpstreamInit(fixture.prev, download);
    const char *get = "GET /download?id=close HTTP/1.1\r\nHost: example.test\r\n\r\n";
    submitSplitRequest(
        fixture.http, download_first ? download : upload, download_first ? get : kIncompleteUploadRequest);
    submitSplitRequest(
        fixture.http, download_first ? upload : download, download_first ? kIncompleteUploadRequest : get);
    twfRequireEqualText(fixture.next_capture.events, "I", "split service must initialize exactly once");
    finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
    dispatchSplitClose(&fixture);
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static void casePendingDownloadPressure(bool download_first, bool cancel_before_pairing,
                                        split_init_signal_t during_init, bool finish_on_pause, const char *expected)
{
    twfSetCase("HttpServer split preserves the pending download Pause across pairing");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD  = recordOwnedTransportFinish;
    fixture.next->fnInitU    = signalDuringSplitInit;
    fixture.next->fnPayloadU = captureSplitBody;
    if (finish_on_pause)
        fixture.next->fnInitU = finishHeldService;
    signal_during_main_init = during_init;
    line_t *upload          = createObservedTransport(&fixture);
    line_t *download        = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    tunnelUpstreamInit(fixture.http, download);
    const char *get  = "GET /download?id=hold HTTP/1.1\r\nHost: example.test\r\n\r\n";
    const char *post = "POST /upload?id=hold HTTP/1.1\r\nHost: example.test\r\nContent-Length: 2\r\n\r\nq";
    if (download_first)
        submitSplitRequest(fixture.http, download, get);
    else
        submitSplitRequest(fixture.http, upload, post);
    tunnelHoldPressure(fixture.prev, download, false);
    if (cancel_before_pairing)
        tunnelReleaseDownstreamInput(fixture.prev, download);
    requireNoNextCallbacks(&fixture.next_capture, "unpaired transport exposed producer pressure");
    if (download_first)
        submitSplitRequest(fixture.http, upload, post);
    else
        submitSplitRequest(fixture.http, download, get);
    httpserver_lstate_t *ls = lineGetState(download, fixture.http);
    twfRequireEqualText(fixture.next_capture.events, expected, "pressure was lost, stale or replayed after body");
    const bool held = during_init == kInitPause || (! cancel_before_pairing && during_init != kInitResume);
    if (finish_on_pause)
    {
        twfRequire(lineIsAlive(upload) && lineIsAlive(download), "service Finish closed a transport inline");
        twfRequireEqualU32(fixture.prev_trace.prev_finish, 0, "pairing notified a sibling during the main Finish");
        dispatchSplitClose(&fixture);
        if (held)
        {
            twfRequire(tunnelFinishIsDeferred(fixture.http, download) && lineIsAlive(upload) &&
                           tunnelConsumerPaused(fixture.http, download, false),
                       "terminal output crossed the pending transport hold");
            tunnelReleaseDownstreamInput(fixture.prev, download);
            dispatchSplitClose(&fixture);
        }
        twfRequireLineStateZeroed(upload, fixture.http, "Finish during Pause left upload HTTP state");
        twfRequireLineStateZeroed(download, fixture.http, "Finish during Pause left download HTTP state");
        twfRequireEqualU32(fixture.prev_trace.prev_finish, 2, "pairing repeated Finish on a retired transport");
    }
    else
    {
        twfRequire(tunnelConsumerPaused(fixture.next, ls->split_main_line, false) == held,
                   "split service did not reflect the latest download pressure");
        requireCallbacksOnLine(&fixture.next_capture, ls->split_main_line, "split pressure crossed on the wrong line");
        finishServiceFromNext(fixture.next, ls->split_main_line);
        dispatchSplitClose(&fixture);
        if (held)
        {
            twfRequire(tunnelFinishIsDeferred(fixture.http, download) && lineIsAlive(upload) &&
                           tunnelConsumerPaused(fixture.http, download, false),
                       "terminal output crossed the pending transport hold");
            tunnelReleaseDownstreamInput(fixture.prev, download);
            dispatchSplitClose(&fixture);
        }
    }
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static void casePairedChunkBatch(bool late_download)
{
    twfSetCase("HttpServer delivers the entire coalesced chunk batch across worker turns");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD             = recordOwnedTransportFinish;
    fixture.next->fnPayloadU            = waitingBody;
    line_t              *upload         = fixtureCreateInitializedLine(&fixture);
    line_t              *download       = fixtureCreateInitializedLine(&fixture);
    httpserver_tstate_t *ts             = tunnelGetState(fixture.http);
    ts->no_split_upload_buffering_limit = true;
    submitSplitRequest(fixture.http,
                       upload,
                       "POST /upload?id=batch HTTP/1.1\r\nHost: unit.test\r\nTransfer-Encoding: chunked\r\n\r\n");
    const char *request = "GET /download?id=batch HTTP/1.1\r\nHost: unit.test\r\n\r\n";
    if (! late_download)
        submitSplitRequest(fixture.http, download, request);
    waiting_bytes = waiting_depth = waiting_max_depth = 0;
    waiting_nested_after = waiting_nested_length = 0;
    waiting_inject                               = false;
    /* The first 16 KiB receive slice contains one complete chunk and
     * a short prefix of the next. The batch spans several FIFO turns. */
    enum
    {
        kChunks = 256,
        kBody   = 16372,
        kChunk  = kBody + 8
    };
    sbuf_t *batch = bufferpoolGetBestFit(fixture.env.pool, kChunks * kChunk, 0);
    for (unsigned i = 0; i < kChunks; ++i)
    {
        uint8_t *wire = sbufGetMutablePtr(batch) + i * kChunk;
        memoryCopy(wire, "3ff4\r\n", 6);
        memorySet(wire + 6, 'q', kBody);
        memoryCopy(wire + 6 + kBody, "\r\n", 2);
    }
    sbufSetLength(batch, kChunks * kChunk);
    tunnelNextUpstreamPayload(fixture.prev, upload, batch);
    if (late_download)
    {
        requireNoNextCallbacks(&fixture.next_capture, "unpaired chunk batch opened a service");
        submitSplitRequest(fixture.http, download, request);
    }
    httpTestSettle(fixture.env.loop);
    twfRequireEqualText(fixture.next_capture.events, "I", "chunk batch did not open a service line");
    twfRequireEqualU32(waiting_bytes, kChunks * kBody, "coalesced chunk batch lost data");
    finishServiceFromNext(fixture.next, fixture.next_capture.lines[0]);
    dispatchSplitClose(&fixture);
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
}

static void casePairedLargeChunk(bool coalesced, bool nested_pair)
{
    twfSetCase("HttpServer paired split progressively drains a 1 GiB declared chunk");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetupSplitPairing(&fixture);
    fixture.prev->fnFinishD  = recordOwnedTransportFinish;
    fixture.next->fnPayloadU = waitingBody;

    line_t *upload   = createObservedTransport(&fixture);
    line_t *download = createObservedTransport(&fixture);
    tunnelUpstreamInit(fixture.http, upload);
    tunnelUpstreamInit(fixture.http, download);
    waiting_bytes = waiting_depth = waiting_max_depth = 0;
    waiting_nested_after                              = nested_pair ? 32771U : 0;
    waiting_nested_length                             = nested_pair ? 131U : 0;
    waiting_inject                                    = nested_pair;
    waiting_http                                      = fixture.http;
    waiting_upload                                    = upload;
    const char *requests[]                            = {
        "POST /upload?id=large HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n40000000\r\n",
        "GET /download?id=large HTTP/1.1\r\nHost: example.test\r\n\r\n"};
    line_t *lines[] = {upload, download};
    for (unsigned i = 0; i < ARRAY_SIZE(requests); ++i)
    {
        sbuf_t *request = bufferpoolGetSmallBuffer(fixture.env.pool);
        sbufWrite(request, requests[i], strlen(requests[i]));
        sbufSetLength(request, strlen(requests[i]));
        tunnelUpstreamPayload(fixture.http, lines[i], request);
        if (i == 0 && nested_pair)
        {
            sbuf_t *body = bufferpoolGetBestFit(fixture.env.pool, waiting_nested_after, 0);
            sbufSetLength(body, waiting_nested_after);
            memorySet(sbufGetMutablePtr(body), 'q', waiting_nested_after);
            tunnelUpstreamPayload(fixture.http, upload, body);
            twfRequireEqualU32(waiting_bytes, 0, "unpaired split upload exposed its body before pairing");
        }
    }
    httpserver_lstate_t *ls        = lineGetState(upload, fixture.http);
    line_t              *main_line = ls->split_main_line;
    twfRequire(main_line != NULL, "large chunk split transport did not pair");
    const uint32_t initial = waiting_nested_after + waiting_nested_length;
    twfRequireEqualU32(waiting_bytes, initial, "pairing lost or recursively dispatched nested input");
    const uint32_t total = 4U * 1024U * 1024U;
    for (uint32_t offset = 0; offset < total;)
    {
        uint32_t length = min(total - offset, coalesced ? total : 16381U);
        sbuf_t  *body   = bufferpoolGetBestFit(fixture.env.pool, length, 0);
        sbufSetLength(body, length);
        memorySet(sbufGetMutablePtr(body), 'q', length);
        tunnelUpstreamPayload(fixture.http, upload, body);
        offset += length;
        httpTestSettle(fixture.env.loop);
        twfRequireEqualU32(waiting_bytes, initial + offset, "paired split waited for the whole declared chunk");
        twfRequire(! tunnelInputHasItem(fixture.http, upload, true) && ! lineInputCost(upload, true).charge,
                   "paired split retained unbounded chunk input");
    }
    twfRequireEqualU32(waiting_max_depth, 1, "pair-triggered upload recursively entered body delivery");
    finishServiceFromNext(fixture.next, main_line);
    dispatchSplitClose(&fixture);
    twfRequireLineStateZeroed(upload, fixture.http, "paired upload retained state after Finish");
    twfRequireLineStateZeroed(download, fixture.http, "paired download retained state after Finish");
    releaseClosedTransport(upload);
    releaseClosedTransport(download);
    fixtureTeardownSplitPairing(&fixture);
    waiting_nested_after = waiting_nested_length = 0;
    waiting_http                                 = NULL;
    waiting_upload                               = NULL;
}

typedef enum migration_result_e
{
    kMigrationComplete,
    kMigrationRefused,
    kMigrationDetached,
    kMigrationDestroyed
} migration_result_t;

typedef struct migration_capture_s
{
    tunnel_t          *http;
    line_t            *upload;
    const uint8_t     *expected;
    size_t             expected_length;
    size_t             received;
    migration_result_t result;
    unsigned           deliveries, expected_deliveries;
    bool               piped;
    bool               attached;
} migration_capture_t;

static migration_capture_t *migration_capture;

bool __wrap_pipeTo(tunnel_t *t, line_t *l, wid_t target_wid);
bool __wrap_pipeTo(tunnel_t *t, line_t *l, wid_t target_wid)
{
    twfRequire(migration_capture != NULL && t == migration_capture->http && l == migration_capture->upload &&
                   target_wid == 1,
               "unexpected split migration boundary");
    httpserver_lstate_t *ls = lineGetState(l, t);
    twfRequire(lineTunnelIsAttached(l, t) && ls->line == l && ! tunnelNotifyPending(t, l, true, kHttpReceiveProgress) &&
                   tunnelInputBytes(t, l, true) == migration_capture->expected_length,
               "migration lost the WW suffix or detached the participating child");
    migration_capture->piped    = true;
    migration_capture->attached = migration_capture->result != kMigrationRefused;
    return migration_capture->attached;
}

bool __wrap_pipeReplayUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf);
bool __wrap_pipeReplayUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    migration_capture_t *capture = migration_capture;
    twfRequire(capture != NULL && t == capture->http && l == capture->upload && capture->attached && lineIsAlive(l),
               "migration replay submitted a buffer after detachment or on the wrong pipe");
    /* With zero deliveries the pipe retires during the first submission, before forwarding it. */
    if (capture->expected_deliveries != 0)
    {
        const size_t length = sbufGetLength(buf);
        twfRequire(capture->deliveries < capture->expected_deliveries &&
                       length == min(capture->expected_length - capture->received, (size_t) kTunnelPayloadHandoffBytes),
                   "migration replay changed the prefix, suffix or FIFO delivery boundaries");
        twfRequire(memcmp(sbufGetRawPtr(buf), capture->expected + capture->received, length) == 0,
                   "migration replay changed byte contents or order");
        capture->received += length;
        ++capture->deliveries;
    }
    lineReuseBuffer(l, buf);
    if (capture->result != kMigrationComplete && capture->deliveries == capture->expected_deliveries)
    {
        capture->attached = false;
        if (capture->result == kMigrationDestroyed)
            tunnelCloseFrom(t, l);
    }
    return capture->attached;
}

static void caseMigrationReplay(bool large, bool paused, migration_result_t result, unsigned expected_deliveries)
{
    twfSetCase("HttpServer split migration preserves the full cursor in bounded pieces");
    httpserver_split_callback_fixture_t fixture;
    fixtureSetup(&fixture);
    httpserver_tstate_t *ts   = tunnelGetState(fixture.http);
    ts->h1_transport_mode     = kHttpH1TransportSplit;
    ts->split_upload_method   = (char *) "POST";
    ts->split_download_method = (char *) "GET";
    ts->split_upload_path     = (char *) "/upload";
    ts->split_download_path   = (char *) "/download";
    ts->split_id_name         = (char *) "id";
    ts->split_direction_name  = (char *) "direction";
    ts->split_upload_value    = (char *) "upload";
    ts->split_download_value  = (char *) "download";
    ts->split_upload_map      = hmap_httpserver_split_t_init();
    ts->split_download_map    = hmap_httpserver_split_t_init();
    mutexInit(&ts->split_upload_map_mutex);
    mutexInit(&ts->split_download_map_mutex);

    ts->split_maps_initialized = true;
    line_t *upload             = fixtureCreateInitializedLine(&fixture);
    /* Only worker identity is read under the matching-map lock. This
     * intercepted transfer never dispatches on the remote placeholder. */
    line_t              remote    = {.wid = 1};
    httpserver_lstate_t remote_ls = {
        .line = &remote, .split_role = kHttpServerSplitRoleDownload, .split_download_line = &remote};
    const http1_span_t                   id = {"remote", 6};
    const hmap_httpserver_split_t_result result_entry =
        hmap_httpserver_split_t_emplace(&ts->split_download_map, id, &remote_ls);
    twfRequire(result_entry.inserted, "failed to publish remote split peer");
    remote_ls.split_waiting_id = result_entry.ref->first;

    static const char request[] =
        "POST /upload?id=remote HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1073741824\r\n\r\n";
    const uint32_t body_length   = large ? 2 * kTunnelPayloadHandoffBytes + 65537 : 65537;
    const uint32_t input_length  = sizeof(request) - 1 + body_length;
    uint8_t       *expected      = memoryAllocate(input_length);
    memoryCopy(expected, request, sizeof(request) - 1);
    memorySet(expected + sizeof(request) - 1, 'q', body_length);
    sbuf_t *input = bufferpoolGetBestFit(fixture.env.pool, input_length, 0);
    sbufWriteLarge(input, expected, input_length);
    sbufSetLength(input, input_length);

    migration_capture_t capture = {.http                = fixture.http,
                                   .upload              = upload,
                                   .expected            = expected,
                                   .expected_length     = input_length,
                                   .result              = result,
                                   .expected_deliveries = expected_deliveries};
    migration_capture = &capture;
    if (paused)
        tunnelHoldPressure(fixture.prev, upload, false);
    tunnelUpstreamPayload(fixture.http, upload, input);
    twfRequire(capture.piped, "coalesced split input did not request remote pairing");
    bool dormant = result == kMigrationComplete || result == kMigrationDetached;
    twfRequire(capture.deliveries == expected_deliveries && lineIsAlive(upload) == dormant,
               "migration stopped at the wrong delivery or changed the source lifetime");
    twfRequire(fixture.prev_trace.prev_finish == (dormant ? 0U : 1U), "migration missed or duplicated Finish");
    if (result == kMigrationComplete)
        twfRequire(capture.received == capture.expected_length, "migration lost a coalesced or queued suffix");
    if (dormant)
    {
        const httpserver_lstate_t *ls = lineGetState(upload, fixture.http);
        twfRequire(ls->split_role == kHttpServerSplitRoleMoved && lineTunnelIsAttached(upload, fixture.http),
                   "migration dropped the original participant before wrapper Finish");
        finishOwnedTransport(fixture.prev, upload);
    }
    twfReleaseObservedLine(upload);
    migration_capture = NULL;
    memoryFree(expected);
    remote_ls.split_waiting_id = (http1_span_t) {0};
    twfRequire(hmap_httpserver_split_t_erase(&ts->split_download_map, id) == 1, "migration consumed the remote ID");
    twfRequire(hmap_httpserver_split_t_size(&ts->split_upload_map) == 0 &&
                   hmap_httpserver_split_t_size(&ts->split_download_map) == 0,
               "retained a matched or departed split half");
    hmap_httpserver_split_t_drop(&ts->split_upload_map);
    hmap_httpserver_split_t_drop(&ts->split_download_map);
    mutexDestroy(&ts->split_upload_map_mutex);
    mutexDestroy(&ts->split_download_map_mutex);
    fixtureTeardown(&fixture);
}

static void caseParkedDownload(split_result_t result)
{
    twfSetCase("HttpServer split upload waits for the terminal download transport");
    httpserver_split_callback_fixture_t fixture;
    split_close_capture_t               capture = {0};
    const char                         *request = result == kReleaseSplit
                                                      ? "POST /upload?id=close HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 1050000\r\n\r\n"
                                                      : kIncompleteUploadRequest;
    line_t                             *main    = setupSplitClose(&fixture, &capture, request);
    splitObserveClose(fixture.http, fixture.prev, capture.download, capture.upload, false);
    if (result == kReleaseSplit)
        splitHoldReader(fixture.next, main);
    sbuf_t *last = bufferpoolGetSmallBuffer(fixture.env.pool);
    sbufSetLength(last, 1);
    sbufWrite(last, "x", 1);
    submitInFlightResponse(&fixture, main, capture.download, last);
    finishServiceFromNext(fixture.next, main);
    dispatchSplitClose(&fixture);
    splitRequireWaiting(fixture.env.loop, main);

    const unsigned start    = fixture.next_capture.count;
    split_wait.other_first  = fixtureCreateInitializedLine(&fixture);
    split_wait.other_second = fixtureCreateInitializedLine(&fixture);
    submitSplitRequest(fixture.http,
                       split_wait.other_second,
                       "POST /upload?id=sibling HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 4\r\n\r\n");
    submitSplitRequest(
        fixture.http, split_wait.other_first, "GET /download?id=sibling HTTP/1.1\r\nHost: unit.test\r\n\r\n");
    twfRequire(fixture.next_capture.events[start] == 'I', "second split service did not open");
    line_t *other = fixture.next_capture.lines[start];
    finishServiceFromNext(fixture.next, other);
    dispatchSplitClose(&fixture);
    twfReleaseObservedLine(other);
    splitResolveClose(fixture.env.loop, result);
    teardownSplitClose(&fixture, main);
}

int main(void)
{
    for (split_result_t result = kReleaseSplit; result <= kLoseTransport; ++result)
        caseParkedDownload(result);
    caseFinalHeadersYield();
    caseSplitRefusedResponse();
    caseMalformedPairedChunk(false);
    caseMalformedPairedChunk(true);
    caseMalformedFirstChunk(false);
    caseMalformedFirstChunk(true);
    caseSplitUploadEof(false, false);
    caseSplitUploadEof(true, false);
    caseSplitUploadEof(false, true);
    caseSplitPathTemplates(false);
    caseSplitPathTemplates(true);
    for (http_split_placement_t placement = kHttpSplitPlacementQuery; placement <= kHttpSplitPlacementPath; ++placement)
    {
        caseSplitIdentifier(placement, false);
        caseSplitIdentifier(placement, true);
    }
    for (unsigned role = 0; role < 2; ++role)
    {
        caseUnmatchedDeparture(role, false);
        caseUnmatchedDeparture(role, true);
        caseExpiredSplitHalf(role);
    }
    caseSplitHeaderBytes();
    checkRequestFraming(caseSplitFraming);
    caseSplitLongTarget();
    caseServiceFinishesSplit(false, false);
    caseServiceFinishesSplit(true, false);
    caseServiceFinishesSplit(false, true);
    caseInBandRequestClosesService(false);
    caseInBandRequestClosesService(true);
    caseInBandEndWithParkedResponse(false, false);
    caseInBandEndWithParkedResponse(true, false);
    caseInBandEndWithParkedResponse(false, true);
    caseSplitCloseDuringShutdown(false, false);
    caseSplitCloseDuringShutdown(false, true);
    caseSplitCloseDuringShutdown(true, false);
    casePausedDownloadLeaves();
    caseTransportFinishThenServiceFinish();
    caseMigrationReplay(false, true, kMigrationComplete, 1);
    caseMigrationReplay(true, true, kMigrationComplete, 3);
    caseMigrationReplay(true, false, kMigrationComplete, 3);
    caseMigrationReplay(true, true, kMigrationRefused, 0);
    caseMigrationReplay(true, true, kMigrationDestroyed, 0);
    caseMigrationReplay(true, true, kMigrationDestroyed, 1);
    caseMigrationReplay(true, true, kMigrationDetached, 1);
    caseMigrationReplay(true, false, kMigrationDetached, 2);
    caseMigrationReplay(true, false, kMigrationDetached, 3);
    caseSplitIngressContext(false);
    caseSplitIngressContext(true);
    casePendingDownloadPressure(false, false, kNoInitSignal, false, "IB");
    casePendingDownloadPressure(true, true, kNoInitSignal, false, "IB");
    casePendingDownloadPressure(true, false, kInitPause, false, "IB");
    casePendingDownloadPressure(false, false, kInitResume, false, "IB");
    casePendingDownloadPressure(false, false, kNoInitSignal, true, "I");
    casePendingDownloadPressure(true, false, kNoInitSignal, true, "I");
    casePairedLargeChunk(false, false);
    casePairedLargeChunk(true, false);
    casePairedLargeChunk(true, true);
    casePairedChunkBatch(false);
    casePairedChunkBatch(true);
    const uint32_t sizes[] = {32768, 64 * 1024, SPLICE_PAYLOAD_LIMIT};
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned append = 0; append < 2; ++append)
        {
            uint32_t limit = 131070 * (sizes[i] / 32768);
            caseWaitingBoundary(sizes[i], limit - 1, append, false, false);
            caseWaitingBoundary(sizes[i], limit, append, false, false);
            caseWaitingBoundary(sizes[i], limit + 1, append, false, false);
        }
    caseWaitingBoundary(SPLICE_PAYLOAD_LIMIT, SPLICE_PAYLOAD_LIMIT, false, false, false);
    caseWaitingBoundary(32768, 131071, false, true, false);
    caseWaitingBoundary(65536, 131073, false, false, true);
    caseUnpairedDownloadAbsorbsAllCallbacks();
    casePairedDownloadMapsBackpressureToMain();
    caseTransportRoleAbsorbsAllCallbacks(kHttpServerSplitRoleUnknown,
                                         "HttpServer split unknown transport callback boundary");
    caseTransportRoleAbsorbsAllCallbacks(kHttpServerSplitRoleUpload,
                                         "HttpServer split upload transport callback boundary");
    caseInitializedRoleForwardsSameLine(kHttpServerSplitRoleNone, "HttpServer single-mode callback forwarding");
    caseFinishedNextSuppressesBackpressure();
    caseNestedSplitResponse();
    return 0;
}
