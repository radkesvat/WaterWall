#pragma once

#include "fixtures/single_worker.h"
#include "tunnel_progress.h"

/* A registered TCP creator delivers wire segments to one reader. A test
 * can choose a split or coalesce several deliveries before requesting a
 * single decoder step. The view exists only during that protected turn. */
typedef struct http_test_wire_s
{
    line_t        *line;
    buffer_pool_t *pool;
} http_test_wire_t;

typedef void (*HttpParserStep)(stream_input_t *stream, void *argument);

static struct
{
    buffer_pool_t  *pool;
    tunnel_chain_t *chain;
    tunnel_t       *owner, *reader;
    HttpParserStep  step;
    void           *argument;
} http_test;

static void httpTestInit(tunnel_t *self, line_t *line)
{
    discard self;
    discard line;
}

static input_result_t httpTestReceive(tunnel_t *self, line_t *line, input_t *input)
{
    discard         self;
    discard         line;
    stream_input_t *stream = inputStream(input);
    twfRequire(stream && ! inputIsRetry(input), "fixture wire did not deliver fresh TCP input");
    streamDiscardEmpty(stream);
    return kInputReady;
}

static void httpTestProgress(tunnel_t *self, line_t *line)
{
    twfRequire(http_test.step && tunnelNotified(self, line, true, kNotifyTurn), "unexpected decoder wake");
    stream_input_t *stream = inputStream(tunnelInput(self, line, true));
    streamDiscardEmpty(stream);
    http_test.step(stream, http_test.argument);
    http_test.step     = NULL;
    http_test.argument = NULL;
}

static void httpTestSetup(void)
{
    twfRuntimeSetup();
    globalstateUpdateAllocationPadding(96);
    http_test.pool   = getCurrentWorkerBufferPool();
    http_test.owner  = tunnelCreate(NULL, 0, 0);
    http_test.reader = tunnelCreate(NULL, 0, 0);
    twfRequire(http_test.owner && http_test.reader, "create HTTP fixture endpoints");
    http_test.reader->fnInitU            = httpTestInit;
    http_test.reader->fnPayloadU         = httpTestReceive;
    http_test.reader->onProtocolProgress = httpTestProgress;
    tunnelBind(http_test.owner, http_test.reader);
    tunnel_t *path[] = {http_test.owner, http_test.reader};
    http_test.chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
}

static void httpTestTeardown(void)
{
    twfChainDestroy(http_test.chain);
    tunnelDestroy(http_test.reader);
    tunnelDestroy(http_test.owner);
    twfRuntimeTeardown();
}

static http_test_wire_t httpTestOpen(void)
{
    line_t *line = twfObservedLine(http_test.owner);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    tunnelNextUpstreamInit(http_test.owner, line);
    return (http_test_wire_t) {.line = line, .pool = http_test.pool};
}

static void httpTestClose(http_test_wire_t *wire)
{
    if (lineIsAlive(wire->line))
        tunnelCloseFrom(http_test.owner, wire->line);
    twfRequire(! lineInputCost(wire->line, true).charge, "decoder retained storage after close");
    twfReleaseObservedLine(wire->line);
    *wire = (http_test_wire_t) {0};
}

static void httpTestPush(http_test_wire_t *wire, sbuf_t *buf)
{
    twfRequire(sbufGetLength(buf) <= kTunnelPayloadHandoffBytes, "HTTP fixture exceeded the handoff limit");
    tunnelNextUpstreamPayload(http_test.owner, wire->line, buf);
    twfRequire(lineCanStartWork(wire->line, http_test.reader), "wire input failed admission");
}

static void httpTestBytes(http_test_wire_t *wire, const void *bytes, size_t length)
{
    const uint8_t *source = bytes;
    while (length)
    {
        const size_t count = min(length, (size_t) kTunnelPayloadHandoffBytes);
        sbuf_t      *buf   = bufferpoolGetBestFit(wire->pool, count, bufferpoolGetLargeBufferPadding(wire->pool));
        sbufAppendBytesInPlace(buf, source, count);
        httpTestPush(wire, buf);
        source += count;
        length -= count;
    }
}

static size_t httpTestLength(const http_test_wire_t *wire)
{
    return tunnelInputBytes(http_test.reader, wire->line, true);
}

static void httpTestRun(http_test_wire_t *wire, HttpParserStep step, void *argument)
{
    twfRequire(! http_test.step, "overlapping decoder steps");
    http_test.step     = step;
    http_test.argument = argument;
    twfRequire(tunnelRequestTurn(http_test.reader, wire->line, true, false) && ! http_test.step,
               "the idle decoder did not receive its requested turn");
}

typedef struct http_test_range_s
{
    size_t  length;
    sbuf_t *result;
} http_test_range_t;

static void httpTestExtract(stream_input_t *stream, void *argument)
{
    http_test_range_t *range = argument;
    twfRequire(range->length && range->length <= streamAvailable(stream), "unavailable HTTP fixture range");
    range->result = streamTakeBytes(stream, range->length);
}

static sbuf_t *httpTestTake(http_test_wire_t *wire, size_t length)
{
    http_test_range_t range = {.length = length};
    httpTestRun(wire, httpTestExtract, &range);
    twfRequire(range.result && sbufGetLength(range.result) == length, "decoder lost bytes during extraction");
    return range.result;
}
