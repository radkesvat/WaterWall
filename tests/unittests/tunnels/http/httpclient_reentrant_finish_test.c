/*
 * Covers: httpclient reentrant finish; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseFinishDuringFirstFinalChunkStopsRemainingOutput,
 * caseSplitFinishAbsorbsCompanionBackpressure, caseSplitFailureClosesSiblingDuringFinish,
 * caseSplitFinishClosesSiblingDuringFinalPayload, caseSplitUploadFinishKeepsTheResponse,
 * caseSplitPayloadDistinguishesUploadAndDownloadRoles, caseSplitRetiringDownloadRecyclesLateInput,
 * caseSplitUploadFinishDuringDownloadInit, caseStartupOrdering
 * CTest: waterwall.httpclient_reentrant_finish_unit
 */
/*
 * HttpClient sends the HTTP/1 final chunk while handling upstream Finish. The
 * next tunnel can close or change backpressure during
 * that send, so the finished previous side must never receive a reflection.
 */
#include "HttpClient/structure.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"
#include "tunnel_dispatch.h"
#include "wfrand.h"
#include "wloop_internal.h"

enum
{
    kTestLargeBufferSize = 4096,
    kForcedSendChunkSize = 2,
    kHttp1FinalChunkSize = sizeof("0\r\n\r\n") - 1
};

uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool);

uint32_t __wrap_bufferpoolGetLargeBufferSize(const buffer_pool_t *pool)
{
    discard pool;
    return kForcedSendChunkSize;
}

typedef struct httpclient_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *http;
    tunnel_t        *next;
    line_t          *line;
} httpclient_fixture_t;

typedef struct httpclient_split_observer_s
{
    twf_trace_t *trace;
    line_t      *upload_line;
    line_t      *download_line;
    uint32_t     upload_finish;
    uint32_t     download_finish;
    bool         origin_active;
    bool         finish_download_during_upload_finish;
    bool         finish_download_during_upload_payload;
} httpclient_split_observer_t;

typedef struct httpclient_split_fixture_s
{
    twf_worker_env_t          env;
    twf_trace_t               trace;
    tunnel_t                 *prev;
    tunnel_t                 *http;
    tunnel_t                 *next;
    line_t                   *main_line;
    line_t                   *upload_line;
    line_t                   *download_line;
    httpclient_worker_state_t worker;
    uint8_t                   final_chunk[kHttp1FinalChunkSize + 1];
} httpclient_split_fixture_t;

static input_result_t finishClientFromNextOnFirstPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t      *buf   = inputTake(input);
    twf_trace_t *trace = twfTrace(next);
    ++trace->next_payload;
    trace->next_payload_bytes += sbufGetLength(buf);
    twfRecord(trace, 'P');
    lineReuseBuffer(line, buf);

    twfRequireEqualU32(trace->next_payload, 1, "HttpClient sent payload after the next direction finished");
    tunnelCloseFrom(next, line);
    return kInputReady;
}

static input_result_t pauseAndResumeClientFromNextOnFirstSplitPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t                      *buf      = inputTake(input);
    httpclient_split_observer_t *observer = tunnelGetState(next);
    twf_trace_t                 *trace    = observer->trace;
    twfRequire(! observer->origin_active, "split final output entered the originating close");
    ++trace->next_payload;
    trace->next_payload_bytes += sbufGetLength(buf);
    twfCapture(trace, buf);
    twfRecord(trace, 'P');
    lineReuseBuffer(line, buf);

    if (trace->next_payload == 1)
    {
        if (observer->finish_download_during_upload_payload)
        {
            observer->finish_download_during_upload_payload = false;
            tunnelCloseFrom(next, observer->download_line);
            twfRequire(lineIsAlive(observer->download_line) && ! lineCanStartWork(observer->download_line, next),
                       "sibling close did not defer cleanup and stop independent admission");
            return kInputReady;
        }
        tunnelHoldPressure(next, line, true);
        tunnelReleaseUpstreamInput(next, line);
    }
    return kInputReady;
}

static void recordSplitTransportFinish(tunnel_t *next, line_t *line)
{
    httpclient_split_observer_t *observer = tunnelGetState(next);
    twf_trace_t                 *trace    = observer->trace;
    twfRequire(! observer->origin_active, "split sibling Finish entered the originating close");

    if (line == observer->upload_line)
    {
        twfRequireEqualU32(observer->upload_finish, 0, "split upload transport received Finish twice");
        ++observer->upload_finish;
    }
    else if (line == observer->download_line)
    {
        twfRequireEqualU32(observer->download_finish, 0, "split download transport received Finish twice");
        ++observer->download_finish;
    }
    else
    {
        twfRequire(false, "unexpected line reached the split transport finish observer");
    }

    ++trace->next_finish;
    twfRecord(trace, 'F');

    if (line == observer->upload_line && observer->finish_download_during_upload_finish)
    {
        observer->finish_download_during_upload_finish = false;
        tunnelCloseFrom(next, observer->download_line);
        twfRequire(lineIsAlive(observer->download_line) && ! lineCanStartWork(observer->download_line, next),
                   "sibling close did not defer cleanup and stop independent admission");
    }
}

static void finishSplitMainAtOwner(tunnel_t *prev, line_t *line)
{
    twfRequire(! lineCanStartWork(line, prev->next), "owner Finish exposed an open HTTP producer");
    twfPrevFinish(prev, line);
}

static void finishSplitMainFromOwner(tunnel_t *prev, line_t *line)
{
    tunnelCloseFrom(prev, line);
    twfRequire(! lineCanStartWork(line, prev), "closing owner still admitted independent work");
}

static void finishSplitUploadDuringDownloadInit(tunnel_t *next, line_t *line)
{
    httpclient_split_observer_t *observer = tunnelGetState(next);
    httpclient_lstate_t         *ls       = lineGetState(line, next->prev);
    twfNextInit(next, line);

    // Keep the owned transports inspectable after Finish without keeping them logically alive.
    lineRef(line);
    if (ls->split_role == kHttpClientSplitRoleUpload)
    {
        observer->upload_line = line;
        return;
    }

    twfRequire(ls->split_role == kHttpClientSplitRoleDownload, "unexpected split startup transport role");
    observer->download_line = line;
    tunnelCloseFrom(next, observer->upload_line);
    twfRequire(lineIsAlive(observer->upload_line) && ! lineCanStartWork(observer->upload_line, next),
               "sibling Init failed to defer upload close");
}

static void transportReady(tunnel_t *next, line_t *line)
{
    discard next;
    discard line;
}

static void directInit(tunnel_t *http, line_t *line)
{
    httpclient_lstate_t *ls = lineGetState(line, http);
    httpclientLinestateInitialize(ls, http, line);
    ls->runtime_proto = kHttpClientRuntimeHttp1;
    tunnelNextUpstreamInit(http, line);
}

static void fixtureSetup(httpclient_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpclient_tstate_t), sizeof(httpclient_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->http != NULL, "failed to create the HttpClient tunnel");

    fixture->next->fnPayloadU = finishClientFromNextOnFirstPayload;
    tunnelBind(fixture->prev, fixture->http);
    tunnelBind(fixture->http, fixture->next);

    fixture->http->fnInitU = directInit;
    fixture->http->fnFinishU = httpclientTunnelUpstreamFinish;
    fixture->http->onProtocolProgress = httpclientProgress;
    fixture->http->onLineCleanup = httpclientCleanupLine;
    fixture->http->fnFinishD = httpclientTunnelDownstreamFinish;
    fixture->next->fnInitU = transportReady;
    discard httpTestChain(fixture->http);
    fixture->line = httpTestLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
}

static void fixtureTeardown(httpclient_fixture_t *fixture)
{
    twfRequireNoLeakedBuffers();
    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->http->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static void splitFixtureInitializeLine(tunnel_t *http, line_t *line, line_t *main_line, line_t *upload_line,
                                       line_t *download_line, httpclient_split_role_t role)
{
    httpclient_lstate_t *ls = lineGetState(line, http);
    httpclientLinestateInitialize(ls, http, line);
    ls->runtime_proto       = kHttpClientRuntimeHttp1;
    ls->split_role          = role;
    ls->split_main_line     = main_line;
    ls->split_upload_line   = upload_line;
    ls->split_download_line = download_line;
    stringCopyN(ls->split_id, "unit-test-split", sizeof(ls->split_id));
    if (role != kHttpClientSplitRoleMain)
    {
        ls->split_upload_started = role == kHttpClientSplitRoleUpload;
        httpclientOwnedLineRegister(ls);
    }
}

/* Terminal-only cases start with both halves open. Wire startup is
 * exercised separately using the real constructor and capture callbacks. */
static void splitFixtureInit(tunnel_t *http, line_t *main)
{
    line_t *upload   = httpTestLine(http);
    line_t *download = httpTestLine(http);
    splitFixtureInitializeLine(http, main, main, upload, download, kHttpClientSplitRoleMain);
    splitFixtureInitializeLine(http, upload, main, upload, download, kHttpClientSplitRoleUpload);
    splitFixtureInitializeLine(http, download, main, upload, download, kHttpClientSplitRoleDownload);
    tunnelNextUpstreamInit(http, upload);
    tunnelNextUpstreamInit(http, download);
    httpclientLinkReader(lineGetState(download, http), main);
}

static void splitFixtureInitializeWorker(httpclient_split_fixture_t *fixture)
{
    httpclient_tstate_t *ts = tunnelGetState(fixture->http);
    ts->h1_transport_mode   = kHttpH1TransportSplit;
    ts->worker_count        = 1;
    ts->workers             = &fixture->worker;
    list_init(&fixture->worker.split_closes);
    fixture->http->fnInitU    = httpclientTunnelUpstreamInit;
    fixture->http->fnFinishU  = httpclientTunnelUpstreamFinish;
    fixture->http->onProtocolProgress = httpclientProgress;
    fixture->http->onLineCleanup = httpclientCleanupLine;
    fixture->http->fnFinishD  = httpclientTunnelDownstreamFinish;
    fixture->http->fnPayloadU = httpclientTunnelUpstreamPayload;
    fixture->http->onRetryUpstream = httpclientWireReady;
    fixture->http->fnPayloadD      = httpclientTunnelDownstreamPayload;
    discard httpTestChain(fixture->http);
}

static void splitFixtureDispatchCloses(httpclient_split_fixture_t *fixture)
{
    twfRequire(! lineIsAlive(fixture->main_line), "split main owner left its line alive before deferred close");
    for (unsigned i = 0; i < 8 && wloopDeferPending(&fixture->worker.split_close_deferred); ++i)
        twfRequire(wloopProcessEvents(fixture->env.loop, 0) >= 0, "split close continuation dispatch failed");
    twfRequire(! wloopDeferPending(&fixture->worker.split_close_deferred) && list_empty(&fixture->worker.split_closes),
               "split close continuation did not settle the queued transports");
}

static void splitFixtureSetupAtOpening(httpclient_split_fixture_t *fixture, bool opening)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpclient_tstate_t), sizeof(httpclient_lstate_t));
    fixture->next = tunnelCreate(NULL, sizeof(httpclient_split_observer_t), 0);
    twfRequire(fixture->http != NULL && fixture->next != NULL, "failed to create the split HttpClient fixture");

    fixture->prev->fnFinishD  = finishSplitMainAtOwner;
    fixture->http->fnFinishU  = httpclientTunnelUpstreamFinish;
    fixture->http->onProtocolProgress = httpclientProgress;
    fixture->http->onLineCleanup = httpclientCleanupLine;
    fixture->next->fnPayloadU = pauseAndResumeClientFromNextOnFirstSplitPayload;
    fixture->next->fnFinishU  = recordSplitTransportFinish;
    tunnelBind(fixture->prev, fixture->http);
    tunnelBind(fixture->http, fixture->next);

    splitFixtureInitializeWorker(fixture);
    if (! opening)
        fixture->http->fnInitU = splitFixtureInit;
    fixture->next->fnInitU = transportReady;
    fixture->main_line     = httpTestLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, fixture->main_line);
    httpclient_lstate_t *main = lineGetState(fixture->main_line, fixture->http);
    fixture->upload_line      = main->split_upload_line;
    fixture->download_line    = main->split_download_line;
    if (opening)
    {
        lineRef(fixture->upload_line);
        lineRef(fixture->download_line);
    }

    httpclient_split_observer_t *observer = tunnelGetState(fixture->next);
    *observer                             = (httpclient_split_observer_t) {
                                    .trace = &fixture->trace, .upload_line = fixture->upload_line, .download_line = fixture->download_line};

    fixture->trace.capture          = fixture->final_chunk;
    fixture->trace.capture_capacity = kHttp1FinalChunkSize;
}

static void splitFixtureSetup(httpclient_split_fixture_t *fixture)
{
    splitFixtureSetupAtOpening(fixture, false);
}

static void splitFixtureTeardown(httpclient_split_fixture_t *fixture)
{
    twfRequireNoLeakedBuffers();

    twfRequire(! lineIsAlive(fixture->upload_line), "split upload line was not destroyed before teardown");
    twfRequire(! lineIsAlive(fixture->download_line), "split download line was not destroyed before teardown");
    twfReleaseObservedLine(fixture->upload_line);
    twfReleaseObservedLine(fixture->download_line);

    twfRequire(! lineIsAlive(fixture->main_line), "split main owner left its line alive after Finish");
    twfReleaseObservedLine(fixture->main_line);
    twfRequire(fixture->worker.owned_lines == NULL && list_empty(&fixture->worker.split_closes),
               "split fixture retained an owned line");
    twfChainDestroy(fixture->http->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static size_t upload_body, chunks, terminal_bytes;
static bool   completing;

static sbuf_t *bodyInput(size_t length, size_t charge, char value)
{
    sbuf_t *buf = charge ? httpTestChargedBuffer(charge) : twfTrackAcquired(sbufCreateWithPadding(length, 64));
    sbufSetLength(buf, length);
    memorySet(sbufGetMutablePtr(buf), value, length);
    return buf;
}

static input_result_t observeUpload(tunnel_t *next, line_t *l, input_t *input)
{
    sbuf_t        *buf    = inputTake(input);
    const size_t   length = sbufGetLength(buf);
    const uint8_t *data   = sbufGetRawPtr(buf);
    if (completing)
    {
        twfRequire(terminal_bytes + length <= kHttp1FinalChunkSize &&
                       ! memcmp(data, "0\r\n\r\n" + terminal_bytes, length),
                   "incorrect terminal chunk");
        terminal_bytes += length;
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    const size_t outer     = kHttp1ChunkBody + 1;
    const size_t second    = (1024U * 1024U) + 1U;
    const size_t remaining = upload_body < outer            ? outer - upload_body
                             : upload_body < outer + second ? outer + second - upload_body
                                                            : 1;
    const size_t take      = min(remaining, (size_t) kHttp1ChunkBody);
    char         prefix[20];
    size_t       digits = (size_t) snprintf(prefix, sizeof(prefix), "%zx\r\n", take);
    twfRequire(length == digits + take + 2 && ! memcmp(data, prefix, digits) && ! memcmp(data + length - 2, "\r\n", 2),
               "incomplete chunk or body overtook an active suffix");
    const char expected = upload_body < outer ? 'a' : upload_body < outer + second ? 'b' : 'c';
    for (size_t i = 0; i < take; ++i)
        twfRequire(data[digits + i] == (uint8_t) expected, "HTTP upload byte order changed");
    upload_body += take;
    lineReuseBuffer(l, buf);
    if (++chunks == 1)
    {
        tunnel_t    *http   = next->prev;
        const size_t charge = (2U << 20) + kSbufAllocationAlignment;
        tunnelUpstreamPayload(http, l, bodyInput(second, charge, 'b'));
        tunnelUpstreamPayload(http, l, bodyInput(0, 512, 0));
        tunnelUpstreamPayload(http, l, bodyInput(1, 512, 'c'));
        twfRequire(lineCanStartWork(l, http) && chunks == 1 && lineRunnableEventCount(l) == 3,
                   "direct HTTP writer ran or refused a waiting body during the first chunk");
    }
    return kInputReady;
}

static void caseQueuedUpload(void)
{
    twfSetCase("direct HTTP/1 finishes its original suffix before a large queued upload");
    httpclient_fixture_t f;
    fixtureSetup(&f);
    f.http->fnPayloadU = httpclientTunnelUpstreamPayload;
    f.next->fnPayloadU = observeUpload;
    upload_body = chunks = terminal_bytes = 0;
    completing                            = false;
    const size_t outer                    = kHttp1ChunkBody + 1;
    tunnelNextUpstreamPayload(f.prev, f.line, bodyInput(outer, 0, 'a'));
    twfRequire(upload_body == outer + (1024U * 1024U) + 2U && lineIsAlive(f.line), "HTTP truncated a queued body");
    completing = true;
    tunnelCloseFrom(f.prev, f.line);
    twfRequire(terminal_bytes == kHttp1FinalChunkSize && f.trace.next_finish == 1 && ! f.trace.prev_finish,
               "HTTP completion did not send one terminal chunk before Finish");
    fixtureTeardown(&f);
}

static void caseFinishDuringFirstFinalChunkStopsRemainingOutput(void)
{
    twfSetCase("HttpClient Finish during first final-chunk payload");

    httpclient_fixture_t fixture;
    fixtureSetup(&fixture);

    const uint32_t initial_refc = twfLineRefCount(fixture.line);
    tunnelCloseFrom(fixture.prev, fixture.line);

    twfRequireEqualText(fixture.trace.seq, "P", "HttpClient emitted a callback after re-entrant Finish");
    twfRequireEqualU32(fixture.trace.next_payload, 1, "HttpClient did not stop after the first payload");
    twfRequireEqualU32(
        fixture.trace.next_payload_bytes, kForcedSendChunkSize, "HttpClient did not use the forced first chunk");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "HttpClient reflected Finish toward the finished next side");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HttpClient reflected Finish toward the original sender");
    twfRequire(! lineIsAlive(fixture.line), "managed direct line retained a participant");
    twfRequireLineStateZeroed(fixture.line, fixture.http, "HttpClient line state was not destroyed exactly once");
    twfRequireEqualU32(twfLineRefCount(fixture.line), initial_refc - 1, "HttpClient leaked a line reference");

    fixtureTeardown(&fixture);
}

static void caseSplitFinishAbsorbsCompanionBackpressure(void)
{
    twfSetCase("HttpClient split Finish absorbs companion backpressure");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);

    httpclient_split_observer_t *observer = tunnelGetState(fixture.next);
    observer->origin_active               = true;
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    observer->origin_active = false;
    splitFixtureDispatchCloses(&fixture);

    twfRequireEqualText(fixture.trace.seq,
                        "PPPFF",
                        "split final-chunk backpressure reached the finished previous side or reordered teardown");
    twfRequireEqualU32(fixture.trace.next_payload, 3, "split final chunk was not emitted in all forced fragments");
    twfRequireEqualU32(fixture.trace.next_payload_bytes,
                       kHttp1FinalChunkSize,
                       "split final chunk bytes did not reach the next tunnel");
    twfRequireEqualText((const char *) fixture.final_chunk, "0\r\n\r\n", "split final chunk bytes were corrupted");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "split Finish reflected toward the original sender");
    twfRequireEqualU32(fixture.trace.next_finish, 2, "split transport legs did not each receive one upstream Finish");

    twfRequireEqualU32(observer->upload_finish, 1, "split upload transport did not receive exactly one Finish");
    twfRequireEqualU32(observer->download_finish, 1, "split download transport did not receive exactly one Finish");
    twfRequire(! lineIsAlive(fixture.upload_line), "owned split upload line remained alive");
    twfRequire(! lineIsAlive(fixture.download_line), "owned split download line remained alive");
    twfRequireLineStateZeroed(fixture.main_line, fixture.http, "split main line state was not destroyed exactly once");
    twfRequireLineStateZeroed(
        fixture.upload_line, fixture.http, "split upload line state was not destroyed exactly once");
    twfRequireLineStateZeroed(
        fixture.download_line, fixture.http, "split download line state was not destroyed exactly once");
    twfRequireEqualU32(twfLineRefCount(fixture.main_line), 1, "split main line leaked a reference");
    twfRequireEqualU32(twfLineRefCount(fixture.upload_line), 1, "split upload line leaked a reference");
    twfRequireEqualU32(twfLineRefCount(fixture.download_line), 1, "split download line leaked a reference");
    twfRequireNoLeakedBuffers();

    splitFixtureTeardown(&fixture);
}

static void caseSplitSiblingClosesDuringFinish(void)
{
    twfSetCase("HttpClient split transport Finish tolerates independent companion close");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    httpclient_split_observer_t *observer          = tunnelGetState(fixture.next);
    observer->finish_download_during_upload_finish = true;
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    splitFixtureDispatchCloses(&fixture);
    twfRequire(observer->upload_finish == 1 && ! observer->download_finish && ! fixture.trace.prev_finish,
               "split upload Finish duplicated or reflected a companion close");
    splitFixtureTeardown(&fixture);
}

static void caseSplitRefusedUpload(bool opening)
{
    twfSetCase("HttpClient split refused upload aborts each attached line");

    httpclient_split_fixture_t fixture;
    splitFixtureSetupAtOpening(&fixture, opening);
    httpclient_split_observer_t *observer          = tunnelGetState(fixture.next);
    observer->origin_active                        = true;

    /* A private startup byte limit and a retained active cursor's
     * allocation limit are both stricter than inline WW delivery. */
    sbuf_t *overflow =
        opening ? bodyInput(kHttpClientPendingMaxBytes + 1U, 0, 'X')
                : bodyInput(kHttp1ChunkBody + 1U, kHttpClientPendingMaxCharge + kSbufAllocationAlignment, 'X');
    tunnelNextUpstreamPayload(fixture.prev, fixture.main_line, overflow);
    observer->origin_active = false;
    splitFixtureDispatchCloses(&fixture);

    twfRequire(fixture.main_line->aborting && fixture.upload_line->aborting && fixture.download_line->aborting &&
                   ! fixture.trace.prev_finish && ! observer->upload_finish && ! observer->download_finish &&
                   ! fixture.trace.next_payload,
               "refused split bytes allowed orderly completion");
    twfRequire(! lineIsAlive(fixture.upload_line) && ! lineIsAlive(fixture.download_line),
               "split failure left an owned transport alive");
    twfRequireLineStateZeroed(fixture.main_line, fixture.http, "split failure retained main state");
    twfRequireLineStateZeroed(fixture.upload_line, fixture.http, "split failure retained upload state");
    twfRequireLineStateZeroed(fixture.download_line, fixture.http, "split failure retained download state");
    twfRequireEqualU32(twfLineRefCount(fixture.main_line), 1, "split failure leaked a main reference");
    twfRequireEqualU32(twfLineRefCount(fixture.upload_line), 1, "split failure leaked an upload reference");
    twfRequireEqualU32(twfLineRefCount(fixture.download_line), 1, "split failure leaked a download reference");
    splitFixtureTeardown(&fixture);
}

static void caseSplitFinishClosesSiblingDuringFinalPayload(void)
{
    twfSetCase("HttpClient split final payload absorbs a sibling Finish");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    httpclient_split_observer_t *observer           = tunnelGetState(fixture.next);
    observer->finish_download_during_upload_payload = true;
    observer->origin_active                         = true;
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    observer->origin_active = false;
    splitFixtureDispatchCloses(&fixture);

    twfRequireEqualU32(fixture.trace.prev_finish, 0, "split sibling Finish reflected toward the finished source");
    twfRequireEqualU32(fixture.trace.next_payload, 3, "download Finish interrupted the pending upload terminator");
    twfRequireEqualU32(observer->upload_finish, 1, "split sibling Finish did not close upload once");
    twfRequireEqualU32(observer->download_finish, 0, "split sibling Finish reflected toward its download sender");
    twfRequire(! lineIsAlive(fixture.upload_line) && ! lineIsAlive(fixture.download_line),
               "split sibling Finish left an owned transport alive");
    twfRequireLineStateZeroed(fixture.main_line, fixture.http, "split sibling Finish retained main state");
    twfRequireLineStateZeroed(fixture.upload_line, fixture.http, "split sibling Finish retained upload state");
    twfRequireLineStateZeroed(fixture.download_line, fixture.http, "split sibling Finish retained download state");
    twfRequireEqualU32(twfLineRefCount(fixture.main_line), 1, "split sibling Finish leaked main reference");
    twfRequireEqualU32(twfLineRefCount(fixture.upload_line), 1, "split sibling Finish leaked upload reference");
    twfRequireEqualU32(twfLineRefCount(fixture.download_line), 1, "split sibling Finish leaked download reference");
    splitFixtureTeardown(&fixture);
}

static sbuf_t *splitBytes(httpclient_split_fixture_t *fixture, const char *text)
{
    const uint32_t length = (uint32_t) stringLength(text);
    sbuf_t        *buf    = bufferpoolGetBestFit(fixture->env.pool, length, 0);
    sbufSetLength(buf, length);
    memoryCopy(sbufGetMutablePtr(buf), text, length);
    return buf;
}

static input_result_t finishSplitMainDuringResponse(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordPrevPayload(prev, line, buf);
    finishSplitMainFromOwner(prev, line);
    return kInputReady;
}

static void caseSplitResponseClosePreservesUploadTerminator(void)
{
    twfSetCase("HttpClient response-triggered application Finish preserves split close order");
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    fixture.prev->fnPayloadD = finishSplitMainDuringResponse;
    fixture.trace.capture    = NULL;

    tunnelDownstreamPayload(
        fixture.http, fixture.download_line, splitBytes(&fixture, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"));
    twfRequire(! lineIsAlive(fixture.main_line), "response did not close the borrowed line at its owner");
    twfRequireEqualText(fixture.trace.seq, "p", "returning response bypassed the pending split close order");
    splitFixtureDispatchCloses(&fixture);
    twfRequireEqualText(fixture.trace.seq, "pPPPFF", "deferred close skipped or reordered the final upload");
    splitFixtureTeardown(&fixture);
}

/* The server closes both transports when its response ends, and the upload's Finish, with nothing queued
 * behind it, can arrive first. The end of the response is still in flight on the download. */
static void caseSplitUploadFinishKeepsTheResponse(bool complete)
{
    twfSetCase("HttpClient split upload Finish keeps the response arriving on the download");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    httpclient_split_observer_t *observer = tunnelGetState(fixture.next);

    tunnelCloseFrom(fixture.next, fixture.upload_line);
    twfRequire(! lineIsAlive(fixture.upload_line), "split upload Finish left its transport alive");
    twfRequire(lineIsAlive(fixture.download_line), "split upload Finish closed the download before the response ended");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "split upload Finish closed main before the response ended");
    twfRequireEqualU32(observer->upload_finish, 0, "split upload Finish was reflected toward its sender");

    tunnelUpstreamPayload(fixture.http, fixture.main_line, splitBytes(&fixture, "late"));
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "an upload after the upload transport ended closed main");

    const char *response = complete ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                                    : "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n";
    tunnelDownstreamPayload(fixture.http, fixture.download_line, splitBytes(&fixture, response));
    twfRequireEqualU32(
        fixture.trace.prev_payload_bytes, 5, "the response body did not reach main after the upload ended");

    tunnelCloseFrom(fixture.next, fixture.download_line);
    twfRequire(fixture.trace.prev_finish == complete && fixture.main_line->aborting == ! complete &&
                   fixture.download_line->aborting == ! complete,
               "the download did not validate the final trailer boundary after upload Finish");
    twfRequireEqualU32(observer->download_finish, 0, "the download Finish was reflected toward its sender");
    twfRequire(! lineIsAlive(fixture.main_line), "download Finish left the application alive at its owner");
    twfRequireLineStateZeroed(fixture.main_line, fixture.http, "split teardown retained main state");
    twfRequireLineStateZeroed(fixture.upload_line, fixture.http, "split teardown retained upload state");
    twfRequireLineStateZeroed(fixture.download_line, fixture.http, "split teardown retained download state");
    twfRequireEqualU32(twfLineRefCount(fixture.main_line), 1, "split teardown leaked a main reference");
    twfRequireEqualU32(twfLineRefCount(fixture.upload_line), 1, "split teardown leaked an upload reference");
    twfRequireEqualU32(twfLineRefCount(fixture.download_line), 1, "split teardown leaked a download reference");
    splitFixtureTeardown(&fixture);
}

static void caseSplitDownloadFinishDefersUpload(bool upload_finishes)
{
    twfSetCase("HttpClient download Finish destroys its exact line before its sibling closes");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);

    httpclient_split_observer_t *observer = tunnelGetState(fixture.next);
    observer->origin_active               = true;
    tunnelCloseFrom(fixture.next, fixture.download_line);
    observer->origin_active = false;
    twfRequire(! lineIsAlive(fixture.download_line), "download Finish returned with its owned line alive");
    twfRequire(! lineIsAlive(fixture.main_line) && fixture.trace.prev_finish == 1,
               "download Finish did not settle the application at its owner");
    twfRequire(lineIsAlive(fixture.upload_line) && fixture.trace.next_finish == 0,
               "sibling upload closed before the original download Finish returned");

    if (upload_finishes)
    {
        tunnelCloseFrom(fixture.next, fixture.upload_line);
        twfRequire(! lineIsAlive(fixture.upload_line), "independent upload Finish retained the owned line");
    }
    splitFixtureDispatchCloses(&fixture);
    twfRequireEqualU32(observer->upload_finish, upload_finishes ? 0 : 1, "upload notification settled incorrectly");
    twfRequireEqualU32(observer->download_finish, 0, "download Finish reflected toward its sender");
    splitFixtureTeardown(&fixture);
}

static void caseSplitDownloadEof(bool application_closed, bool truncated)
{
    twfSetCase("a split download EOF waits for the accepted response cursor");
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    fixture.trace.capture = NULL;
    tunnelPrevDownstreamPayload(fixture.next,
                                fixture.download_line,
                                splitBytes(&fixture, "HTTP/1.1 200 OK\r\nContent-Length: 1050000\r\n\r\n"));
    tunnelHoldDownstreamInput(fixture.prev, fixture.main_line);
    const uint32_t length = truncated ? 1050000 - 3 : 1050000;
    tunnelPrevDownstreamPayload(fixture.next, fixture.download_line, bodyInput(length, 0, 'q'));
    httpclient_lstate_t *wire = lineGetState(fixture.download_line, fixture.http);
    twfRequire(httpReceiveHasInput(&wire->receive) && ! fixture.trace.prev_payload,
               "response receiver did not hold the unread suffix");
    tunnelCloseFrom(fixture.next, fixture.download_line);
    httpTestSettle(fixture.env.loop);
    twfRequire(tunnelFinishIsDeferred(fixture.http, fixture.download_line) && ! fixture.trace.prev_finish,
               "download EOF passed a retained response");
    if (application_closed)
        finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    else
        tunnelReleaseDownstreamInput(fixture.prev, fixture.main_line);
    httpTestSettle(fixture.env.loop);
    splitFixtureDispatchCloses(&fixture);
    if (truncated)
        twfRequire(fixture.main_line->aborting && fixture.download_line->aborting && fixture.upload_line->aborting &&
                       fixture.trace.prev_payload_bytes == length && ! fixture.trace.prev_finish &&
                       ! fixture.trace.next_finish,
                   "short download completed the application or its sibling");
    else
        twfRequire(fixture.trace.prev_payload_bytes == (application_closed ? 0 : length) &&
                       fixture.trace.prev_finish == (unsigned) ! application_closed && fixture.trace.next_finish == 1,
                   "download EOF lost response bytes or reflected Finish");
    splitFixtureTeardown(&fixture);
}

static void caseSplitShutdownSettlesDeferredClose(bool accepted)
{
    twfSetCase(accepted ? "HttpClient quiescence hands accepted split closes to worker stop"
                        : "HttpClient worker stop settles refused split close continuation");

    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    if (! accepted)
    {
        wloopCloseNormalAdmission(fixture.env.loop);
        wloopBeginQuiesce(fixture.env.loop);
    }

    httpclient_split_observer_t *observer = tunnelGetState(fixture.next);
    observer->origin_active               = true;
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    observer->origin_active = false;
    twfRequire((wloopDeferPending(&fixture.worker.split_close_deferred)) == accepted &&
                   lineIsAlive(fixture.upload_line) == accepted && lineIsAlive(fixture.download_line) == accepted,
               "quiescence did not cancel late split close admission");

    wloopCloseNormalAdmission(fixture.env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(fixture.env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    httpclientTunnelOnWorkerStop(fixture.http, 0, wwLifecycleProcessShutdown());
    twfRequireEqualText(fixture.trace.seq, "", "worker Stop emitted canceled final output");
    twfRequire(twfComponentTimers(fixture.env.loop) == 0, "worker stop retained the split close continuation");
    splitFixtureTeardown(&fixture);
}

static input_result_t closeAdmissionOnFirstSplitPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRecordNextPayload(next, line, buf);
    if (twfTrace(next)->next_payload == 1)
    {
        twfRequire(wloopCloseNormalAdmission(getCurrentWorkerLoop()), "failed to close admission during final output");
    }
    return kInputReady;
}

static void caseSplitClosesFinishTheirAdmittedSnapshot(void)
{
    twfSetCase("HttpClient finishes its split-close snapshot before observing stop");
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    fixture.trace.capture    = NULL;
    fixture.next->fnPayloadU = closeAdmissionOnFirstSplitPayload;
    fixture.next->fnFinishU  = twfNextFinish;

    line_t *main = httpTestLine(fixture.prev);
    tunnelNextUpstreamInit(fixture.prev, main);
    httpclient_lstate_t *mls      = lineGetState(main, fixture.http);
    line_t              *upload   = mls->split_upload_line;
    line_t              *download = mls->split_download_line;

    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    finishSplitMainFromOwner(fixture.prev, main);
    twfRequire(wloopProcessEvents(fixture.env.loop, 0) >= 0, "split close dispatch failed");
    twfRequireEqualText(fixture.trace.seq, "PPPFPPPFFF", "stop request interrupted the admitted split-close snapshot");
    twfRequire(! lineIsAlive(fixture.upload_line) && ! lineIsAlive(fixture.download_line) && ! lineIsAlive(upload) &&
                   ! lineIsAlive(download),
               "the admitted split-close snapshot did not settle all of its lines");

    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(fixture.env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    httpclientTunnelOnWorkerStop(fixture.http, 0, wwLifecycleStartupRollback());
    twfRequireEqualText(fixture.trace.seq, "PPPFPPPFFF", "abortive Stop repeated an already-settled split close");
    twfRequire(! lineIsAlive(upload) && ! lineIsAlive(download), "Stop retained the second split pair");
    twfReleaseObservedLine(upload);
    twfReleaseObservedLine(download);
    twfReleaseObservedLine(main);
    splitFixtureTeardown(&fixture);
}

static void caseSplitShutdownClosesActiveTrio(void)
{
    twfSetCase("HttpClient worker stop retires its active split transports");
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);

    wloopCloseNormalAdmission(fixture.env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(fixture.env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    httpclientTunnelOnWorkerStop(fixture.http, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(fixture.main_line) && fixture.main_line->aborting && fixture.upload_line->aborting &&
                   fixture.download_line->aborting,
               "worker stop did not retire the whole split trio");
    twfRequireEqualText(fixture.trace.seq, "", "worker Stop reported completion for a canceled trio");
    splitFixtureTeardown(&fixture);
}

static void caseSplitUploadFinishDuringDownloadInit(void)
{
    twfSetCase("HttpClient split startup upload Finish reaches the main owner");

    httpclient_split_fixture_t fixture;
    memoryZero(&fixture, sizeof(fixture));
    twfWorkerEnvSetup(&fixture.env, kTestLargeBufferSize, 0);
    fixture.prev = twfCreatePrevTunnel(&fixture.trace);
    fixture.http = tunnelCreate(NULL, sizeof(httpclient_tstate_t), sizeof(httpclient_lstate_t));
    fixture.next = tunnelCreate(NULL, sizeof(httpclient_split_observer_t), 0);
    twfRequire(fixture.http != NULL && fixture.next != NULL, "failed to create the split startup fixture");
    fixture.prev->fnFinishD  = finishSplitMainAtOwner;
    fixture.next->fnInitU    = finishSplitUploadDuringDownloadInit;
    fixture.next->fnPayloadU = twfNextPayload;
    fixture.next->fnFinishU  = recordSplitTransportFinish;
    tunnelBind(fixture.prev, fixture.http);
    tunnelBind(fixture.http, fixture.next);

    splitFixtureInitializeWorker(&fixture);
    httpclient_split_observer_t *observer = tunnelGetState(fixture.next);
    observer->trace                       = &fixture.trace;
    fixture.main_line                     = httpTestLine(fixture.prev);
    tunnelNextUpstreamInit(fixture.prev, fixture.main_line);
    splitFixtureDispatchCloses(&fixture);

    twfRequireEqualU32(fixture.trace.next_init, 2, "split startup did not initialize both transports");
    twfRequireEqualU32(fixture.trace.next_payload, 0, "split startup sent headers after its upload finished");
    twfRequireEqualU32(fixture.trace.prev_finish, 1, "split startup failure did not finish main exactly once");
    twfRequireEqualU32(observer->upload_finish, 0, "split startup reflected Finish toward its upload sender");
    twfRequireEqualU32(observer->download_finish, 1, "split startup did not finish download exactly once");
    twfRequire(! lineIsAlive(observer->upload_line), "split startup failure retained upload");
    twfRequire(! lineIsAlive(observer->download_line), "split startup failure retained download");
    twfRequireLineStateZeroed(fixture.main_line, fixture.http, "split startup failure retained main state");
    twfRequireLineStateZeroed(observer->upload_line, fixture.http, "split startup failure retained upload state");
    twfRequireLineStateZeroed(observer->download_line, fixture.http, "split startup failure retained download state");
    twfRequireEqualU32(twfLineRefCount(fixture.main_line), 1, "split startup failure leaked a main reference");
    twfRequireEqualU32(twfLineRefCount(observer->upload_line), 1, "split startup failure leaked an upload reference");
    twfRequireEqualU32(
        twfLineRefCount(observer->download_line), 1, "split startup failure leaked a download reference");
    twfRequireNoLeakedBuffers();

    twfReleaseObservedLine(fixture.main_line);
    twfReleaseObservedLine(observer->upload_line);
    twfReleaseObservedLine(observer->download_line);
    twfChainDestroy(fixture.http->chain);
    tunnelDestroy(fixture.prev);
    tunnelDestroy(fixture.http);
    tunnelDestroy(fixture.next);
    twfWorkerEnvTeardown(&fixture.env);
}

static line_t *g_split_prev_payload_line;

static input_result_t recordSplitPrevPayloadLine(tunnel_t *prev, line_t *line, input_t *input)
{
    sbuf_t *buf               = inputTake(input);
    g_split_prev_payload_line = line;
    twfRecordPrevPayload(prev, line, buf);
    return kInputReady;
}

static void caseSplitPayloadDistinguishesUploadAndDownloadRoles(void)
{
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);

    g_split_prev_payload_line      = NULL;
    fixture.prev->fnPayloadD       = recordSplitPrevPayloadLine;
    uint8_t response_capture[16]   = {0};
    fixture.trace.capture          = response_capture;
    fixture.trace.capture_capacity = sizeof(response_capture);
    const char *response           = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *upload_resp     = splitBytes(&fixture, response);
    tunnelDownstreamPayload(fixture.http, fixture.upload_line, upload_resp);

    twfRequire(g_split_prev_payload_line == NULL, "upload-line response targeted an application line");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "upload-line response reached the application");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, 0, "upload-line response forwarded payload bytes");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "upload-line response closed main");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "upload-line response closed a transport");
    twfRequire(twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, upload_resp),
               "upload-line response was not recycled");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "upload-line response was not recycled once");
    httpclient_lstate_t *upload_ls = lineGetState(fixture.upload_line, fixture.http);
    twfRequire(! upload_ls->h1_headers_parsed && ! tunnelInputHasItem(fixture.http, fixture.upload_line, false),
               "upload-line response entered HTTP parser");
    twfRequire(lineIsAlive(fixture.main_line) && lineIsAlive(fixture.upload_line) && lineIsAlive(fixture.download_line),
               "upload-line response closed a split line");

    tunnelDownstreamPayload(fixture.http, fixture.download_line, splitBytes(&fixture, response));

    twfRequireEqualU32(fixture.trace.prev_payload, 1, "download-line response did not arrive exactly once");
    twfRequire(g_split_prev_payload_line == fixture.main_line,
               "download-line response did not arrive on the exact borrowed main line");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, 5, "download-line response delivered the wrong length");
    twfRequire(fixture.trace.capture_len == 5 && memoryEqual(response_capture, "hello", 5),
               "download-line response body was corrupted");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "valid download response closed main");
    twfRequire(lineIsAlive(fixture.main_line) && lineIsAlive(fixture.upload_line) && lineIsAlive(fixture.download_line),
               "valid download response closed a split line");

    fixture.trace.capture          = fixture.final_chunk;
    fixture.trace.capture_len      = 0;
    fixture.trace.capture_capacity = kHttp1FinalChunkSize;
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    splitFixtureDispatchCloses(&fixture);
    g_split_prev_payload_line = NULL;
    splitFixtureTeardown(&fixture);
}

static void caseSplitRetiringDownloadRecyclesLateInput(void)
{
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);

    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    twfRequire(! lineIsAlive(fixture.main_line), "main line remained alive after owner Finish");
    twfRequire(lineIsAlive(fixture.download_line), "download line died before deferred close");
    twfRequire(wloopDeferPending(&fixture.worker.split_close_deferred) && ! list_empty(&fixture.worker.split_closes),
               "split transports were not queued for deferred close");
    twfRequireEqualU32(fixture.trace.len, 0, "main Finish emitted callbacks before deferred close");

    const uint32_t recycles_before = twfRecycleCount();
    sbuf_t        *late            = splitBytes(&fixture, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    tunnelDownstreamPayload(fixture.http, fixture.download_line, late);

    twfRequire(twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, late),
               "late download input on retiring transport was not recycled");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "late download input was not recycled once");
    twfRequireEqualU32(fixture.trace.len, 0, "late download input produced an unexpected callback");
    twfRequireEqualU32(fixture.trace.prev_payload, 0, "late download input produced an application payload");
    twfRequireEqualU32(fixture.trace.prev_est, 0, "late download input produced an application Est");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "late download input produced an application Finish");
    twfRequire(lineIsAlive(fixture.download_line), "late download input destroyed the awaiting transport early");

    splitFixtureDispatchCloses(&fixture);
    twfRequireEqualText(fixture.trace.seq, "PPPFF", "deferred close did not settle normal upload/download teardown");
    splitFixtureTeardown(&fixture);
}

#include "http_split_finish_cases.h"

static void caseSplitUploadWakeDeadline(void)
{
    twfSetCase("a split upload wake cannot take a suffix after the application deadline");
    httpclient_split_fixture_t f;
    splitFixtureSetup(&f);
    f.next->fnPayloadU           = twfNextPayload;
    f.trace.capture              = NULL;
    GSTATE.line_close_timeout_ms = 25;

    // The upload retains one byte. Further input and Finish wait on the main.
    wloopEnterOperation();
    tunnelNextUpstreamPayload(f.prev, f.main_line, bodyInput(kHttp1ChunkBody + 1U, 0, 'a'));
    tunnelNextUpstreamPayload(f.prev, f.main_line, bodyInput(1, 0, 'b'));
    finishSplitMainFromOwner(f.prev, f.main_line);
    wloopLeaveOperation(f.env.loop);
    twfRequire(f.trace.next_payload == 1 && f.main_line->close_item &&
                   tunnelReceiverPayloadPending(f.http, f.main_line, true) && ! lineRunnableEventCount(f.main_line),
               "split upload did not park Finish behind a second body");

    split_wait.now_us = f.main_line->close_deadline_ms * 1000;
    twfRequire(wloopProcessEvents(f.env.loop, 0) >= 0, "could not run the split upload wake");
    split_wait.now_us = 0;
    twfRequire(f.trace.next_payload == 1 && ! f.trace.next_finish && f.main_line->aborting && f.upload_line->aborting &&
                   f.download_line->aborting,
               "late split wake sent a body or completed the expired application");
    splitFixtureTeardown(&f);
}

typedef enum split_startup_pressure_e
{
    kNoPressure,
    kEarlyPause,
    kEarlyResume,
    kPauseDuringDownloadInit,
    kResumeDuringDownloadInit,
    kCloseDuringReplay,
    kYieldDuringOpening,
    kPauseDuringBody,
    kBlockDuringBody,
    kCloseEmpty,
    kBlockOpening,
    kLoseOpening,
    kExpireOpening
} split_startup_pressure_t;

typedef struct httpclient_startup_fixture_s
{
    httpclient_split_fixture_t base;
    char                       wire[2048];
    size_t                     wire_length;
    char                       download[512];
    size_t                     download_length;
    split_startup_pressure_t   pressure;
    unsigned                   finish_at, body_frames;
    bool                       in_init, injected, transport_finished;
} httpclient_startup_fixture_t;

static httpclient_startup_fixture_t *startup_fixture;

static sbuf_t *startupPayload(line_t *line, const char *text)
{
    size_t  length = strlen(text);
    sbuf_t *buf    = bufferpoolGetBestFit(lineGetBufferPool(line), (uint32_t) length, kHttpClientRequiredPaddingLeft);
    sbufSetLength(buf, (uint32_t) length);
    sbufWrite(buf, text, (uint32_t) length);
    return buf;
}

static void startupEst(tunnel_t *prev, line_t *line)
{
    httpclient_startup_fixture_t *f = startup_fixture;
    twfRequire(! f->in_init, "reverse Est entered an active Init");
    twfPrevEst(prev, line);
    if (f->pressure != kCloseEmpty)
        tunnelNextUpstreamPayload(prev, line, startupPayload(line, "first"));
}

static void checkTransportIngress(line_t *line, line_t *main)
{
    const address_context_t *src    = lineGetSourceAddressContext(line);
    const address_context_t *source = lineGetSourceAddressContext(main);
    const address_context_t *dest   = lineGetDestinationAddressContext(line);
    twfRequire(src->port == 8443 && line->routing_context.local_listener_port == 8443 &&
                   line->routing_context.peer_source_port == 4040 && src->proto_tcp && addresscontextIsIp(src) &&
                   ipAddrEqualsExact(&src->ip_address, &source->ip_address),
               "split transport Init lost application source or observed ports");
    twfRequire(src->domain != NULL && src->domain != source->domain && ! src->domain_resolved,
               "split transport Init lost independent observed name storage or its resolution marker");
    twfRequireEqualText(src->domain, "peer.example", "split transport Init changed the observed source name");
    twfRequire(lineHasAuthenticatedUsername(line, "test-user") &&
                   lineGetAuthenticatedUsername(line) != lineGetAuthenticatedUsername(main),
               "split transport Init lost the independent user copy");
    twfRequire(addresscontextGetTransportOffer(dest) == kAddressContextTransportTcp && dest->port == 0 &&
                   ! addresscontextIsIp(dest) && lineGetMark(line) == NULL,
               "split transport inherited application destination or mark");
}

static void startupInit(tunnel_t *next, line_t *line)
{
    httpclient_startup_fixture_t *f  = startup_fixture;
    httpclient_lstate_t          *ls = lineGetState(line, next->prev);
    twfNextInit(next, line);
    if (ls->split_role == kHttpClientSplitRoleDownload)
        f->base.download_line = line;
    else
        f->base.upload_line = line;
    if (line != f->base.main_line)
    {
        lineRef(line);
        checkTransportIngress(line, f->base.main_line);
        if (line == f->base.upload_line && f->pressure != kNoPressure && f->pressure <= kCloseDuringReplay)
        {
            tunnelHoldPressure(f->base.prev, f->base.main_line, false);
            if (f->pressure == kEarlyResume)
                tunnelReleaseDownstreamInput(f->base.prev, f->base.main_line);
        }
        if (line == f->base.download_line)
        {
            if (f->pressure == kPauseDuringDownloadInit)
            {
                /* Older feedback on the upload must keep the startup wake
                 * behind both Init submissions across a dispatch yield. */
                for (unsigned i = 0; i < 130; ++i)
                    tunnelPrevDownstreamEst(next, f->base.upload_line);
                tunnelHoldPressure(f->base.prev, f->base.main_line, false);
            }
            if (f->pressure == kResumeDuringDownloadInit)
                tunnelReleaseDownstreamInput(f->base.prev, f->base.main_line);
        }
    }
    f->in_init = true;
    tunnelPrevDownstreamEst(next, line);
    f->in_init = false;
}

static void startupSourceResume(tunnel_t *prev, line_t *line)
{
    httpclient_startup_fixture_t *f = startup_fixture;
    if (f->transport_finished && f->finish_at >= 3)
    {
        if (f->finish_at == 4)
            twfRequire(tunnelInputGated(f->base.http, line, true) &&
                           tunnelReceiverPayloadPending(f->base.http, line, true),
                       "download opening did not leave in-flight application input at HTTP");
        finishSplitMainFromOwner(prev, line);
        if (f->finish_at == 4)
            twfRequire(lineIsAlive(line) && line->close_deadline_ms && ! lineCanStartWork(line, prev),
                       "source Finish bypassed the parked startup bytes");
    }
    else
        twfRequire(false, "unexpected startup owner wake");
}

static input_result_t startupCapture(tunnel_t *next, line_t *line, input_t *incoming)
{
    sbuf_t                       *buf = inputTake(incoming);
    httpclient_startup_fixture_t *f = startup_fixture;
    twfRequire(! f->transport_finished || f->finish_at >= 3,
               "HttpClient sent startup output after the exact transport finished");
    if (line == f->base.download_line)
    {
        const size_t length = sbufGetLength(buf);
        twfRequire(length < sizeof(f->download) - f->download_length, "download header capture overflow");
        memoryCopy(f->download + f->download_length, sbufGetRawPtr(buf), length);
        f->download_length += length;
        lineReuseBuffer(line, buf);
        if (f->download_length == length && f->finish_at != 3)
            tunnelNextUpstreamPayload(f->base.prev, f->base.main_line, startupPayload(f->base.main_line, "last"));
        if (f->finish_at == 4 && strstr(f->download, "\r\n\r\n") != NULL)
        {
            f->transport_finished = true;
            f->base.prev->fnEstD  = startupSourceResume;
            tunnelDownstreamEst(f->base.prev, f->base.main_line);
        }
        return kInputReady;
    }
    twfRequire(line == f->base.upload_line, "startup output used an unexpected line");
    const bool body   = strstr(f->wire, "\r\n\r\n") != NULL;
    if (body && f->base.download_line != NULL)
        twfRequire(strstr(f->download, "\r\n\r\n") != NULL, "upload body preceded the complete download header");
    size_t     length = sbufGetLength(buf);
    twfRequire(length < sizeof(f->wire) - f->wire_length, "startup wire capture overflow");
    memoryCopy(f->wire + f->wire_length, sbufGetRawPtr(buf), length);
    f->wire_length += length;
    f->wire[f->wire_length] = '\0';
    lineReuseBuffer(line, buf);

    if (! f->injected)
    {
        /* The two-byte seam makes this callback interrupt the request header. */
        f->injected = true;
        if (f->pressure == kYieldDuringOpening)
            for (unsigned i = 0; i < 2 * kTunnelDispatchQuantum; ++i)
                tunnelPrevDownstreamEst(next, line);
        /* With no parked input Finish can reach HttpClient while both
         * headers and the first body are still private to the pair. */
        if (f->finish_at != 3 || ! f->base.download_line)
            tunnelNextUpstreamPayload(f->base.prev, f->base.main_line, startupPayload(f->base.main_line, "later"));
    }
    if (body && ++f->body_frames == 1)
    {
        if (f->pressure == kPauseDuringBody)
            tunnelHoldPressure(next, line, true);
        if (f->pressure == kBlockDuringBody)
            tunnelHoldUpstreamInput(next, line);
    }
    if ((f->finish_at == 1 && ! body) || (f->finish_at == 2 && body))
    {
        f->transport_finished = true;
        tunnelCloseFrom(next, line);
        twfRequire(! lineCanStartWork(line, next), "retired startup receiver admitted work");
    }
    else if (f->finish_at == 3 && ! body && ! f->transport_finished)
    {
        f->transport_finished = true;
        if (f->pressure >= kBlockOpening)
            tunnelHoldUpstreamInput(next, line);
        f->base.prev->fnEstD = startupSourceResume;
        tunnelDownstreamEst(f->base.prev, f->base.main_line);
    }
    return kInputReady;
}

static size_t large_upload;

static input_result_t captureLargeUpload(tunnel_t *next, line_t *upload, input_t *input)
{
    sbuf_t        *buf  = inputTake(input);
    const unsigned size = (unsigned) min(large_upload, (size_t) kHttp1ChunkBody);
    char           prefix[16];
    const int      n     = snprintf(prefix, sizeof(prefix), "%x\r\n", size);
    const uint8_t *bytes = sbufGetRawPtr(buf);
    twfRequire(n > 0 && size && sbufGetLength(buf) == (size_t) n + size + 2 && memcmp(bytes, prefix, n) == 0 &&
                   bytes[n] == 'X' && memcmp(bytes + n + size - 1, "X\r\n", 3) == 0,
               "split upload broke a chunk boundary");
    large_upload -= size;
    lineReuseBuffer(upload, buf);
    if (! large_upload)
        tunnelHoldPressure(next, upload, true);
    return kInputReady;
}

static void caseStartupOrdering(bool split, unsigned finish_at, split_startup_pressure_t pressure)
{
    const char *finish_names[] = {"FIFO payload",
                                  "header peer Finish",
                                  "body peer Finish",
                                  "header source Finish",
                                  "download header source Finish"};
    char        case_name[128];
    snprintf(
        case_name, sizeof(case_name), "HttpClient %s startup: %s", split ? "split" : "direct", finish_names[finish_at]);
    twfSetCase(case_name);
    httpclient_startup_fixture_t f   = {0};
    startup_fixture                  = &f;
    f.finish_at                      = finish_at;
    f.pressure                       = pressure;
    httpclient_split_fixture_t *base = &f.base;
    twfWorkerEnvSetup(&base->env, kTestLargeBufferSize, 96);
    cJSON *settings = cJSON_Parse(split ? "{\"host\":\"unit.test\",\"http-version\":1,\"http1-mode\":\"split\"}"
                                        : "{\"host\":\"unit.test\",\"http-version\":1,\"method\":\"POST\"}");
    twfRequire(settings != NULL, "invalid startup fixture settings");
    static char node_name[] = "http-startup-test";
    static char node_type[] = "HttpClient";
    node_t      node        = {.name = node_name, .type = node_type, .node_settings_json = settings};
    base->prev              = twfCreatePrevTunnel(&base->trace);
    base->http              = httpclientTunnelCreate(&node);
    base->next              = twfCreateNextTunnel(&base->trace);
    twfRequire(base->http != NULL, "startup fixture construction failed");
    base->prev->fnFinishD  = finishSplitMainAtOwner;
    base->prev->fnEstD     = startupEst;
    base->next->fnInitU    = startupInit;
    base->next->fnPayloadU = startupCapture;
    tunnelBind(base->prev, base->http);
    tunnelBind(base->http, base->next);
    tunnel_chain_t *chain = httpTestChain(base->http);
    base->main_line       = httpTestLine(base->prev);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(base->main_line), IP_PROTO_TCP);
    if (split)
    {
        address_context_t *source = lineGetSourceAddressContext(base->main_line);
        twfRequire(addresscontextSetIpAddressPortProtocol(source, "192.0.2.10", 8443, IP_PROTO_TCP) &&
                       addresscontextSetObservedDomain(source, (const uint8_t *) "peer.example", 12) &&
                       addresscontextSetIpAddressPortProtocol(
                           lineGetDestinationAddressContext(base->main_line), "192.0.2.20", 443, IP_PROTO_TCP),
                   "failed to set application endpoint context");
        source->domain_resolved                              = false;
        base->main_line->routing_context.local_listener_port = 8443;
        base->main_line->routing_context.peer_source_port    = 4040;
        const line_mark_t mark                               = {{0x12, 0x34}};
        lineSetMark(base->main_line, &mark);
        lineAddAuthenticatedCredentials(base->main_line, "test-user", NULL);
    }
    tunnelNextUpstreamInit(base->prev, base->main_line);
    if (split)
    {
        twfRequire(! f.in_init && f.wire_length == 0 && f.download_length == 0,
                   "split sent headers before Init feedback");
        if (pressure == kBlockOpening)
        {
            tunnelHoldPressure(base->prev, base->main_line, false);
            twfRequire(tunnelConsumerPaused(base->next, base->download_line, false),
                       "application pressure did not reach the download before opening");
        }
        if (pressure == kCloseDuringReplay)
        {
            twfRequire(tunnelConsumerPaused(base->next, base->download_line, false),
                       "pending application hold missed the download startup boundary");
            tunnelCloseFrom(base->next, base->download_line);
        }
        if (pressure == kPauseDuringDownloadInit)
        {
            twfRequire(wloopProcessEvents(base->env.loop, 0) >= 0 && ! f.wire_length && ! f.download_length,
                       "a yielded upload allowed early opening headers");
            httpTestSettle(base->env.loop);
        }
        twfRequire(wloopProcessEvents(base->env.loop, 0) >= 0, "split header continuation failed");
        if (pressure != kCloseDuringReplay)
        {
            /* A parked application body cannot delay its own opening.
             * A rejected header or a departing idle source must stop the
             * writer on the very first fragment. */
            if (pressure == kYieldDuringOpening || finish_at == 1 || pressure == kCloseEmpty)
                twfRequire(f.wire_length == kForcedSendChunkSize && f.download_length == 0,
                           "opening continued through unanswered upload feedback");
            else
                twfRequire(f.wire_length >= kForcedSendChunkSize &&
                               (! f.download_length || strstr(f.wire, "\r\n\r\n") != NULL),
                           "download preceded the complete upload header");
            if (pressure == kYieldDuringOpening)
            {
                twfRequire(lineRunnableEventCount(base->upload_line) > 0 && lineIsAlive(base->main_line),
                           "first-fragment rejection did not survive a worker yield");
                httpTestSettle(base->env.loop);
                twfRequire(f.wire_length == kForcedSendChunkSize && f.download_length == 0,
                           "rejected header resumed through a yielded Finish");
            }
            if (finish_at != 1 && finish_at != 3)
            {
                for (unsigned i = 0; ! f.download_length; ++i)
                    twfRequire(i < 8 && wloopProcessEvents(base->env.loop, 0) >= 0, "upload header stalled");
                twfRequire(strstr(f.wire, "\r\n\r\n") != NULL && f.download_length >= kForcedSendChunkSize,
                           "fragment replay lost the upload cursor or download header");
                for (unsigned i = 0; ! strstr(f.download, "\r\n\r\n"); ++i)
                    twfRequire(i < 8 && wloopProcessEvents(base->env.loop, 0) >= 0, "download header stalled");
                if (! finish_at && pressure != kPauseDuringBody && pressure != kBlockDuringBody)
                    for (unsigned i = 0; f.body_frames != 3 || tunnelConsumerPaused(base->prev, base->main_line, true);
                         ++i)
                        twfRequire(i < 8 && wloopProcessEvents(base->env.loop, 0) >= 0, "startup upload stalled");
            }
        }
    }

    /* The direct owner can retire before a queued Est reaches it. No
     * independent publication may enter the detached source. */
    twfRequireEqualU32(base->trace.prev_est, ! split && finish_at == 3 ? 0 : 1, "startup misdelivered Est");
    if (pressure != kCloseDuringReplay)
        twfRequire(f.injected, "startup did not exercise header-output reentry");
    if (pressure == kPauseDuringBody || pressure == kBlockDuringBody)
    {
        twfRequire(wloopProcessEvents(base->env.loop, 0) >= 0, "final pressure wake failed");
        twfRequire(tunnelConsumerPaused(base->prev, base->main_line, true),
                   "split startup released the source before final upload pressure settled");
        twfRequire(f.body_frames == 1 && tunnelInputGated(base->http, base->main_line, true) &&
                       tunnelReceiverPayloadPending(base->http, base->main_line, true),
                   "upload drain passed a blocked or paused body or kept in-flight bytes outside WW");
        tunnelReleaseUpstreamInput(base->next, base->upload_line);
        for (unsigned i = 0; f.body_frames != 3 || tunnelConsumerPaused(base->prev, base->main_line, true); ++i)
            twfRequire(i < 8 && wloopProcessEvents(base->env.loop, 0) >= 0, "upload suffix stalled");
        twfRequireEqualText(base->trace.seq, "IIe", "upload Resume failed to release the held application once");
    }
    else if (pressure != kNoPressure && pressure <= kCloseDuringReplay)
    {
        twfRequire(base->trace.next_init == 2, "split startup lost an Init");
        if (pressure != kCloseDuringReplay)
        {
            bool held = pressure == kEarlyPause || pressure == kPauseDuringDownloadInit;
            twfRequire(tunnelConsumerPaused(base->next, base->download_line, false) == held &&
                           ! tunnelConsumerPaused(base->prev, base->main_line, true),
                       "split startup lost read pressure or kept upload pressure after replay");
        }
    }
    if (pressure >= kBlockOpening)
    {
        httpTestSettle(base->env.loop);
        twfRequire(wloopProcessEvents(base->env.loop, 0) >= 0 && tunnelFinishIsDeferred(base->http, base->main_line) &&
                       base->main_line->close_item && f.wire_length == kForcedSendChunkSize && ! f.download_length &&
                       ! tunnelReceiverPayloadPending(base->next, base->upload_line, true) &&
                       ! wloopDeferPending(&getCurrentWorker()->dispatch.wake),
                   "pending application Finish could not wait for blocked split headers");
        if (pressure == kBlockOpening)
        {
            twfRequire(! tunnelConsumerPaused(base->next, base->download_line, false),
                       "departed application still held the download while the upload header was blocked");
            tunnelReleaseUpstreamInput(base->next, base->upload_line);
        }
        else if (pressure == kLoseOpening)
            tunnelCloseFrom(base->next, base->download_line);
        else
        {
            split_wait.deadline = base->main_line->close_deadline_ms;
            splitExpire(base->env.loop);
            split_wait.now_us = 0;
        }
    }
    if (pressure == kLoseOpening || pressure == kExpireOpening)
        twfRequire(base->main_line->aborting && base->upload_line->aborting && base->download_line->aborting &&
                       ! f.body_frames && ! base->trace.next_finish && ! lineIsAlive(base->main_line),
                   "canceled opening reported a successful upload");
    else if (pressure == kCloseDuringReplay)
    {
        twfRequire(! lineIsAlive(base->main_line) && ! lineIsAlive(base->download_line) && f.wire_length == 0 &&
                       f.download_length == 0,
                   "closing the download during Pause replay allowed startup output");
    }
    else if (finish_at == 0)
    {
        twfRequire(lineIsAlive(base->main_line), "startup closed a valid application");
        twfRequire(strncmp(f.wire, "POST ", 5) == 0, "HTTP body preceded its opening request header");
        const char *body = strstr(f.wire, "\r\n\r\n");
        /* Direct header output can submit its nested payload before the
         * queued Est. Split startup observes Est first on the owner turn. */
        const char *expected = split ? "5\r\nfirst\r\n5\r\nlater\r\n4\r\nlast\r\n" : "5\r\nlater\r\n5\r\nfirst\r\n";
        twfRequire(body != NULL && strcmp(body + 4, expected) == 0,
                   "startup payload interleaved with the header, remained queued, or lost FIFO order");
        if (pressure == kBlockDuringBody)
        {
            twfSetCase("a ready split upload can exceed its startup queue without bypassing final pressure");
            memoryZero(&base->trace, sizeof(base->trace));
            base->next->fnPayloadU = captureLargeUpload;
            large_upload           = 4U * kTunnelPayloadHandoffBytes;
            sbuf_t *payload        = bufferpoolGetBestFit(lineGetBufferPool(base->main_line), large_upload, 16);
            sbufSetLength(payload, large_upload);
            memorySet(sbufGetMutablePtr(payload), 'X', large_upload);
            tunnelNextUpstreamPayload(base->prev, base->main_line, payload);
            for (unsigned i = 0; i < 10 && lineIsAlive(base->main_line) && large_upload; ++i)
                discard wloopProcessEvents(base->env.loop, 0);
            twfRequire(! large_upload && lineIsAlive(base->main_line), "split lost the active upload");
            twfRequire(tunnelConsumerPaused(base->prev, base->main_line, true),
                       "the final wire Pause escaped the upload hold");
            tunnelReleaseUpstreamInput(base->next, base->upload_line);
            discard wloopProcessEvents(base->env.loop, 0);
            twfRequire(! tunnelConsumerPaused(base->prev, base->main_line, true),
                       "split application retained a stale hold");
        }
    }
    else if (split && finish_at == 2)
    {
        /* Both requests are open before the first upload chunk. An upload
         * Finish now leaves the download available for the response tail. */
        twfRequire(f.transport_finished && lineIsAlive(base->main_line) && lineIsAlive(base->download_line),
                   "upload Finish discarded the already open download");
        tunnelPrevDownstreamPayload(
            base->next,
            base->download_line,
            startupPayload(base->download_line, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"));
        twfRequireEqualU32(base->trace.prev_payload_bytes, 1, "upload Finish lost the download response tail");
        tunnelCloseFrom(base->next, base->download_line);
        twfRequire(! lineIsAlive(base->main_line), "download Finish did not settle the application");
    }
    else if (finish_at == 4 || (split && finish_at == 3 && pressure != kCloseEmpty))
    {
        for (unsigned i = 0; lineIsAlive(base->main_line); ++i)
            twfRequire(i < 64 && wloopProcessEvents(base->env.loop, 0) >= 0, "parked startup Finish stalled");
        twfRequire(f.transport_finished && ! lineIsAlive(base->main_line) && base->trace.next_finish == 0,
                   "source Finish did not detach both transports for deferred close");
        for (unsigned i = 0; base->trace.next_finish != 2; ++i)
            twfRequire(i < 8 && wloopProcessEvents(base->env.loop, 0) >= 0,
                       "deferred upload and download close did not complete");
        const char *body = strstr(f.wire, "\r\n\r\n");
        const char *expected =
            finish_at == 3 ? "5\r\nfirst\r\n0\r\n\r\n" : "5\r\nfirst\r\n5\r\nlater\r\n4\r\nlast\r\n0\r\n\r\n";
        twfRequire(body != NULL && strcmp(body + 4, expected) == 0,
                   "deferred upload close lost pending input before the final chunk");
    }
    else
    {
        twfRequire(f.transport_finished, "startup did not exercise the requested terminal callback");
        twfRequire(! lineIsAlive(base->main_line), "startup failure did not finish its application");
        twfRequireEqualU32(base->trace.prev_finish,
                           finish_at == 3 ? 0 : 1,
                           "startup failure duplicated or reflected application Finish");
        twfRequireEqualU32(base->trace.next_finish,
                           finish_at == 3 && ! split ? 1 : 0,
                           "startup failure duplicated or reflected transport Finish");
    }

    if (finish_at == 3 && (! split || pressure == kCloseEmpty))
    {
        const char *body = strstr(f.wire, "\r\n\r\n");
        if (split)
        {
            twfRequire(body == NULL && f.wire_length == 2, "source loss failed to cancel a partial split header");
            httpclient_lstate_t *upload_ls = lineGetState(base->upload_line, base->http);
            twfRequire(upload_ls->split_retiring && ! upload_ls->split_send_final_chunk,
                       "partial opening header scheduled an invalid final chunk");
        }
        else
            /* On a direct line the active writer owns the header and
             * accepted nested input until the queued source close. */
            twfRequire(body && strcmp(body + 4, "5\r\nlater\r\n0\r\n\r\n") == 0,
                       "direct close interrupted an admitted write or duplicated the final chunk");
    }

    wloopCloseNormalAdmission(base->env.loop);
    tunnelDispatchQuiesce(getCurrentWorker());
    wloopQuiesceNormalWork(base->env.loop);
    tunnelDispatchDrain(getCurrentWorker());
    base->http->onWorkerStop(base->http, 0, wwLifecycleStartupRollback());
    httpclient_tstate_t *ts = tunnelGetState(base->http);
    twfRequire(ts->workers[0].owned_lines == NULL && ! wloopDeferPending(&ts->workers[0].split_close_deferred) &&
                   list_empty(&ts->workers[0].split_closes),
               "startup cleanup retained HTTP owned work");
    if (lineIsAlive(base->main_line))
    {
        tunnelCloseFrom(base->prev, base->main_line);
    }
    twfRequireLineStateZeroed(base->main_line, base->http, "startup cleanup retained application state");
    twfRequireEqualU32(twfLineRefCount(base->main_line), 1, "startup retained an application reference");
    twfReleaseObservedLine(base->main_line);
    line_t *transports[] = {split ? base->upload_line : NULL, base->download_line};
    for (size_t i = 0; i < ARRAY_SIZE(transports); ++i)
    {
        line_t *line = transports[i];
        if (line == NULL)
            continue;
        twfRequire(! lineIsAlive(line), "startup cleanup retained an owned transport");
        twfRequireLineStateZeroed(line, base->http, "startup cleanup retained transport state");
        twfRequireEqualU32(twfLineRefCount(line), 1, "startup retained a transport reference");
        twfReleaseObservedLine(line);
    }
    twfRequireNoLeakedBuffers();
    twfRequire(twfComponentTimers(base->env.loop) == 0, "startup cleanup retained a timer");
    twfChainDestroy(chain);
    httpclientTunnelDestroy(base->http, wwLifecycleStartupRollback());
    tunnelDestroy(base->prev);
    tunnelDestroy(base->next);
    cJSON_Delete(settings);
    twfWorkerEnvTeardown(&base->env);
    startup_fixture = NULL;
}

static void caseParkedUpload(split_result_t result)
{
    twfSetCase("HttpClient split download waits for the terminal upload transport");
    httpclient_split_fixture_t fixture;
    splitFixtureSetup(&fixture);
    splitObserveClose(fixture.http, fixture.next, fixture.upload_line, fixture.download_line, true);
    if (result == kReleaseSplit)
    {
        tunnelPrevDownstreamPayload(fixture.next,
                                    fixture.download_line,
                                    splitBytes(&fixture, "HTTP/1.1 200 OK\r\nContent-Length: 1050000\r\n\r\n"));
        splitHoldReader(fixture.prev, fixture.main_line);
    }
    tunnelNextUpstreamPayload(fixture.prev, fixture.main_line, splitBytes(&fixture, "x"));
    finishSplitMainFromOwner(fixture.prev, fixture.main_line);
    splitFixtureDispatchCloses(&fixture);
    splitRequireWaiting(fixture.env.loop, fixture.main_line);

    line_t *other = httpTestLine(fixture.prev);
    tunnelNextUpstreamInit(fixture.prev, other);
    httpclient_lstate_t *ls = lineGetState(other, fixture.http);
    split_wait.other_first  = ls->split_upload_line;
    split_wait.other_second = ls->split_download_line;
    finishSplitMainFromOwner(fixture.prev, other);
    splitFixtureDispatchCloses(&fixture);
    twfReleaseObservedLine(other);
    splitResolveClose(fixture.env.loop, result);
    splitFixtureTeardown(&fixture);
}

int main(void)
{
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "fixture random initialization failed");
    frandInit();
    caseQueuedUpload();
    caseSplitUploadWakeDeadline();
    caseFinishDuringFirstFinalChunkStopsRemainingOutput();
    caseSplitFinishAbsorbsCompanionBackpressure();
    TEST_RUN_CASE(caseSplitFinishClosesSiblingDuringFinalPayload);
    TEST_RUN_CASE(caseSplitSiblingClosesDuringFinish);
    caseSplitRefusedUpload(true);
    caseSplitRefusedUpload(false);
    caseSplitUploadFinishKeepsTheResponse(true);
    caseSplitUploadFinishKeepsTheResponse(false);
    TEST_RUN_CASE(caseSplitResponseClosePreservesUploadTerminator);
    caseSplitDownloadFinishDefersUpload(false);
    caseSplitDownloadFinishDefersUpload(true);
    caseSplitDownloadEof(false, false);
    caseSplitDownloadEof(true, false);
    caseSplitDownloadEof(false, true);
    for (split_result_t result = kReleaseSplit; result <= kLoseTransport; ++result)
        caseParkedUpload(result);
    caseSplitShutdownSettlesDeferredClose(false);
    caseSplitShutdownSettlesDeferredClose(true);
    caseSplitClosesFinishTheirAdmittedSnapshot();
    caseSplitShutdownClosesActiveTrio();
    TEST_RUN_CASE(caseSplitUploadFinishDuringDownloadInit);
    TEST_RUN_CASE(caseSplitPayloadDistinguishesUploadAndDownloadRoles);
    TEST_RUN_CASE(caseSplitRetiringDownloadRecyclesLateInput);
    for (unsigned finish_at = 0; finish_at < 4; ++finish_at)
    {
        caseStartupOrdering(true, finish_at, kNoPressure);
        caseStartupOrdering(false, finish_at, kNoPressure);
    }
    caseStartupOrdering(true, 4, kNoPressure);
    caseStartupOrdering(true, 3, kCloseEmpty);
    caseStartupOrdering(true, 3, kBlockOpening);
    caseStartupOrdering(true, 3, kLoseOpening);
    caseStartupOrdering(true, 3, kExpireOpening);
    caseStartupOrdering(true, 0, kEarlyPause);
    caseStartupOrdering(true, 0, kEarlyResume);
    caseStartupOrdering(true, 0, kPauseDuringDownloadInit);
    caseStartupOrdering(true, 0, kResumeDuringDownloadInit);
    caseStartupOrdering(true, 0, kCloseDuringReplay);
    caseStartupOrdering(true, 1, kYieldDuringOpening);
    caseStartupOrdering(true, 0, kPauseDuringBody);
    caseStartupOrdering(true, 0, kBlockDuringBody);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
