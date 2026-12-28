/*
 * Covers: httpclient chunked terminator; the explicit inputs, callbacks and expected results below
 * define this suite.
 * Cases: caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes,
 * caseHeaderLimitExcludesDeliveredBody
 * CTest: waterwall.httpclient_chunked_terminator_unit
 */
/*
 * Mirror the server regression: a split terminating chunk must resume trailer
 * scanning, and response body end must not close a single-mode Waterwall line.
 */
#include "HttpClient/structure.h"

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "http_managed_fixture.h"

enum
{
    kTestLargeBufferSize = 4096
};

typedef struct httpclient_chunked_fixture_s
{
    twf_worker_env_t env;
    twf_trace_t      trace;
    tunnel_t        *prev;
    tunnel_t        *http;
    tunnel_t        *next;
    line_t          *line;
} httpclient_chunked_fixture_t;

static void responseInit(tunnel_t *http, line_t *line)
{
    httpclientLinestateInitialize(lineGetState(line, http), http, line);
    tunnelNextUpstreamInit(http, line);
}

static void fixtureSetup(httpclient_chunked_fixture_t *fixture)
{
    memoryZero(fixture, sizeof(*fixture));
    twfWorkerEnvSetup(&fixture->env, kTestLargeBufferSize, 0);

    fixture->prev = twfCreatePrevTunnel(&fixture->trace);
    fixture->http = tunnelCreate(NULL, sizeof(httpclient_tstate_t), sizeof(httpclient_lstate_t));
    fixture->next = twfCreateNextTunnel(&fixture->trace);
    twfRequire(fixture->http != NULL, "failed to create the HttpClient tunnel");

    tunnelBind(fixture->prev, fixture->http);
    tunnelBind(fixture->http, fixture->next);

    fixture->http->onProtocolProgress = httpclientProgress;
    fixture->http->onLineCleanup = httpclientCleanupLine;
    fixture->http->fnInitU    = responseInit;
    fixture->http->fnPayloadD = httpclientTunnelDownstreamPayload;
    fixture->http->fnFinishD  = httpclientTunnelDownstreamFinish;
    discard httpTestChain(fixture->http);
    fixture->line = httpTestLine(fixture->prev);
    tunnelNextUpstreamInit(fixture->prev, fixture->line);
    httpclient_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    ls->runtime_proto     = kHttpClientRuntimeHttp1;
    ls->h1_headers_parsed = true;
    ls->h1_body_mode      = kHttpClientH1BodyChunked;
}

static void fixtureFeed(httpclient_chunked_fixture_t *fixture, const char *bytes)
{
    const uint32_t len = (uint32_t) strlen(bytes);
    sbuf_t        *buf = bufferpoolGetLargeBuffer(fixture->env.pool);
    sbufSetLength(buf, len);
    sbufWrite(buf, bytes, len);
    tunnelPrevDownstreamPayload(fixture->next, fixture->line, buf);
}

static void fixtureTeardown(httpclient_chunked_fixture_t *fixture)
{
    httpclient_lstate_t *ls = lineGetState(fixture->line, fixture->http);
    twfRequire(ls->tunnel == fixture->http, "HttpClient destroyed its state at HTTP body end");
    tunnelCloseFrom(fixture->next, fixture->line);
    twfRequireNoLeakedBuffers();

    twfReleaseObservedLine(fixture->line);
    twfChainDestroy(fixture->http->chain);
    tunnelDestroy(fixture->prev);
    tunnelDestroy(fixture->http);
    tunnelDestroy(fixture->next);
    twfWorkerEnvTeardown(&fixture->env);
}

static void caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes(void)
{
    twfSetCase("HttpClient chunked terminator split across payloads");

    httpclient_chunked_fixture_t fixture;
    fixtureSetup(&fixture);

    fixtureFeed(&fixture, "5\r\nhello\r\n");
    fixtureFeed(&fixture, "0\r\n");

    httpclient_lstate_t *ls = lineGetState(fixture.line, fixture.http);
    twfRequire(! ls->response_complete, "HttpClient completed a partial trailer block");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "HttpClient did not forward exactly one body chunk");
    twfRequireEqualU32(fixture.trace.prev_payload_bytes, 5, "HttpClient forwarded the wrong body length");

    fixtureFeed(&fixture, "\r\n");

    twfRequire(ls->response_complete, "HttpClient did not complete the chunked response");
    twfRequire(lineIsAlive(fixture.line), "HttpClient closed a single-mode line at response body end");
    twfRequireEqualU32(fixture.trace.next_finish, 0, "HttpClient finished the transport at response body end");
    twfRequireEqualU32(fixture.trace.prev_finish, 0, "HttpClient reflected response body end into Finish");
    twfRequire(! tunnelInputHasItem(fixture.http, fixture.line, false), "HttpClient retained chunk trailer bytes");

    fixtureFeed(&fixture, "x");

    twfRequire(! tunnelInputHasItem(fixture.http, fixture.line, false),
               "HttpClient buffered bytes after response completion");
    twfRequireEqualU32(fixture.trace.prev_payload, 1, "HttpClient forwarded trailing response bytes");

    fixtureTeardown(&fixture);
}

/* Stop at the header boundary to inspect the untouched body in the
 * same protected slot as the production parser. */
static bool           header_accepted;
static size_t         header_body_bytes;
static input_result_t inspectHeader(tunnel_t *t, line_t *l, input_t *input)
{
    stream_input_t *wire = inputStream(input);
    header_accepted      = httpclientTransportHandleHttp1ResponseHeaderPhase(t, l, lineGetState(l, t));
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
    twfSetCase("HttpClient checks header size separately from a large delivered body");
    httpclient_chunked_fixture_t fixture;
    fixtureSetup(&fixture);
    httpclient_lstate_t *ls      = lineGetState(fixture.line, fixture.http);
    ls->h1_headers_parsed        = false;
    const char    *header        = "HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n";
    const uint32_t header_length = (uint32_t) stringLength(header);
    const uint32_t length        = LARGE_BUFFER_SIZE_RAM_HIGH;
    sbuf_t        *input         = bufferpoolTryGetBestFit(fixture.env.pool, length, 0);
    memorySet(sbufGetMutablePtr(input), 'b', length);
    sbufSetLength(input, length);
    if (mode == 0)
        memoryCopy(sbufGetMutablePtr(input), header, header_length);
    else if (mode == 1)
        memoryCopy((uint8_t *) sbufGetMutablePtr(input) + kHttp1MaxHeaderBytes, "\r\n\r\n", 4);
    fixture.http->fnPayloadD = inspectHeader;
    tunnelDownstreamPayload(fixture.http, fixture.line, input);
    twfRequire(header_accepted == (mode == 0), "HTTP header admission used the complete delivery length");
    if (header_accepted)
    {
        twfRequire(ls->h1_headers_parsed, "valid coalesced HTTP headers were not parsed");
        twfRequire(header_body_bytes == length - header_length &&
                       tunnelInputBytes(fixture.http, fixture.line, false) == 1,
                   "header parsing lost or consumed the following body");
    }
    fixtureTeardown(&fixture);
}

int main(void)
{
    for (unsigned mode = 0; mode < 3; ++mode)
        caseHeaderLimitExcludesDeliveredBody(mode);
    caseTerminatorSplitAcrossPayloadsResumesAndDropsTrailingBytes();
    return 0;
}
