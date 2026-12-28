/*
 * CTest: waterwall.bgp4_flow_unit
 *
 * TcpListener -> Bgp4Server -> SpeedLimit [-> SpeedLimit] -> DomainResolver -> TcpConnector
 * Only the socket endpoints are probes. The listener owns the line. The connector
 * prepares a literal through its private resolver and can silently stop writes.
 * Drive the real limiter timers on a controlled clock, with no network or sleeps.
 */
#include "Bgp4Server/interface.h"
#include "DomainResolver/interface.h"
#include "SpeedLimit/interface.h"
#include "tunnel_flow_advanced.h"

#include "fixtures/controlled_clock.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_progress.h"

typedef enum
{
    kReadTail,
    kCloseAfterTail,
    kTruncated
} trace_end_t;

enum
{
    kPrefix    = 19,
    kOpenBytes = 10,
    kPartial   = 8,
    kFrame     = kPrefix + 1,
    kOpenFrame = kFrame + kOpenBytes
};

typedef struct flow_trace_s
{
    tunnel_t             *source, *resolver, *sink;
    trace_end_t           end;
    unsigned              initialized, released, resumes, replies;
    unsigned              uploaded, finishes, settlements, cleanups;
    line_cleanup_reason_t reason;
    bool                  delivered;
    uint8_t               frames[kOpenFrame + kFrame * 2];
} flow_trace_t;

static flow_trace_t trace;

static sbuf_t *bytes(line_t *line, const void *data, size_t count)
{
    sbuf_t *b = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufAppendBytesInPlace(b, data, count);
    return b;
}

static void frame(uint8_t *wire, bool open, char body)
{
    // One application byte per frame. The first carries a version 4 OPEN.
    memorySet(wire, 0xff, 16);
    wire[17] = open ? 2 + kOpenBytes : 2;
    wire[18] = open ? 1 : 2;
    if (open)
        wire[kPrefix] = 4;
    wire[kPrefix + (open ? kOpenBytes : 0)] = body;
}

static bool prepare(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *state)
{
    twfRequire(resolver == trace.resolver && owner == trace.sink, "wrong resolver association");
    *(uint16_t *) state = 8080;
    return addresscontextSetIpAddressPortProtocol(
        lineGetDestinationAddressContext(line), "127.0.0.1", 8080, IP_PROTO_TCP);
}

static void initSink(tunnel_t *sink, line_t *line)
{
    const uint16_t *port = domainresolverTunnelGetUserLineState(trace.resolver, line);
    twfRequire(sink == trace.sink && port && *port == 8080 && ! trace.released, "lost prepared connector settings");
    ++trace.initialized;
}

static void destroyPrepared(tunnel_t *resolver, tunnel_t *owner, line_t *line, void *state)
{
    discard resolver;
    discard owner;
    discard line;
    twfRequire(trace.initialized == 1 && *(uint16_t *) state == 8080, "preparation retired before Init");
    ++trace.released;
}

static input_result_t reply(tunnel_t *source, line_t *line, input_t *input)
{
    sbuf_t                *b     = inputTake(input);
    const sbuf_read_view_t view  = sbufGetResidentView(b);
    const size_t           count = trace.replies ? 1 : 2;
    twfRequire(source == trace.source && trace.replies < 2 && view.length == kPrefix + count && view.data[16] == 0 &&
                   view.data[17] == count + 1 && view.data[18] >= 2 && view.data[18] <= 5 &&
                   memoryEqual(view.data + kPrefix, trace.replies ? "R" : "hi", count),
               "reply framing or order changed");
    ++trace.replies;
    lineReuseBuffer(line, b);
    return kInputReady;
}

static input_result_t upload(tunnel_t *sink, line_t *line, input_t *input)
{
    sbuf_t *b = inputTake(input);
    twfRequire(sink == trace.sink && sbufGetResidentPrefixLength(b) == 1 && trace.uploaded < 3 &&
                   sbufGetRawPtr(b)[0] == "ABC"[trace.uploaded] && ! trace.finishes,
               "frame lost, duplicated or out of order");
    ++trace.uploaded;
    lineReuseBuffer(line, b);
    if (trace.uploaded == 1)
        tunnelHoldUpstreamInput(sink, line);
    return kInputReady;
}

static void finishSink(tunnel_t *sink, line_t *line)
{
    discard sink;
    discard line;
    twfRequire(trace.uploaded == 3, "Finish overtook required bytes");
    ++trace.finishes;
}

static void cleanupSink(tunnel_t *sink, line_t *line, line_cleanup_reason_t reason)
{
    discard sink;
    discard line;
    trace.reason = reason;
    ++trace.cleanups;
}

static void settled(void *context, bool delivered)
{
    discard context;
    trace.delivered = delivered;
    ++trace.settlements;
}

static void closeSource(tunnel_t *source, line_t *line)
{
    twfRequire(tunnelFinishDelivery(source, line, true, settled, NULL), "failed to observe Finish");
    tunnelCloseFrom(source, line);
}

static void resumeSource(tunnel_t *source, line_t *line)
{
    twfRequire(! trace.resumes && tunnelProduceUpstream(source, line) == kTunnelFlowProceed && trace.uploaded == 2,
               "premature or repeated Resume");
    ++trace.resumes;
    // The remaining header bytes arrive only when the producer can read again.
    if (trace.end != kTruncated)
        tunnelNextUpstreamPayload(
            source, line, bytes(line, trace.frames + kOpenFrame + kFrame + kPartial, kFrame - kPartial));
    if (trace.end != kReadTail)
        closeSource(source, line);
}

static tunnel_t *limiter(node_t *node)
{
    *node                    = nodeSpeedLimitGet();
    node->node_settings_json = cJSON_Parse(
        "{\"bytes-per-sec\":2,\"token-recharge-rate\":1000,\"limit-mode\":\"per-line\",\"work-mode\":\"pause\"}");
    twfRequire(node->node_settings_json != NULL, "invalid limiter settings");
    return node->createHandle(node);
}

static void advance(wloop_t *loop, uint64_t time)
{
    twfSetTimeMS(time);
    discard wloopProcessEvents(loop, 0);
}

static void run(const char *name, bool serial, trace_end_t end)
{
    twfSetCase(name);
    trace              = (flow_trace_t) {.end = end};
    const uint64_t now = twfRealTimeMS();
    twfSetTimeMS(now);
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 8192, 32);

    node_t    bgp = nodeBgp4ServerGet(), rate, second, dns = nodeDomainResolverGet();
    tunnel_t *decoder = bgp.createHandle(&bgp);
    tunnel_t *first   = limiter(&rate);
    tunnel_t *last    = serial ? limiter(&second) : first;
    trace.source      = tunnelCreate(NULL, 0, 0);
    trace.resolver    = dns.createHandle(&dns);
    trace.sink        = tunnelCreate(NULL, 0, 0);
    twfRequire(decoder && first && last && trace.source && trace.resolver && trace.sink, "construct trace path");

    trace.source->onRetryUpstream = resumeSource;
    trace.source->fnPayloadD      = reply;
    trace.sink->fnInitU           = initSink;
    trace.sink->fnPayloadU        = upload;
    trace.sink->fnFinishU         = finishSink;
    trace.sink->onLineCleanup     = cleanupSink;
    domainresolverTunnelSetPrepareHook(trace.resolver, trace.sink, sizeof(uint16_t), prepare, destroyPrepared);
    tunnel_t *path[] = {trace.source, decoder, first, trace.resolver, trace.sink, NULL};
    if (serial)
    {
        path[3] = last;
        path[4] = trace.resolver;
        path[5] = trace.sink;
    }
    const uint16_t count = serial ? 6 : 5;
    for (uint16_t i = 1; i < count; ++i)
        tunnelBind(path[i - 1], path[i]);
    tunnel_chain_t *chain = twfChainCreate(path, count, false);
    line_t         *line  = twfObservedLine(trace.source);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), IP_PROTO_TCP);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(trace.source, line);
    twfRequire(trace.released == 1 && tunnelIsTransparentForLine(trace.resolver, line),
               "resolver did not release its preparation and become transparent");

    // Spend the initial shared two-byte credit through ordinary downloads.
    tunnelPrevDownstreamPayload(trace.sink, line, bytes(line, "hi", 2));
    frame(trace.frames, true, 'A');
    frame(trace.frames + kOpenFrame, false, 'B');
    frame(trace.frames + kOpenFrame + kFrame, false, 'C');
    tunnelNextUpstreamPayload(trace.source, line, bytes(line, trace.frames, kOpenFrame + kFrame + kPartial));
    twfRequire(tunnelProduceUpstream(trace.source, line) == kTunnelFlowWaiting, "source did not register a retry");
    twfRequire(trace.replies == 1 && tunnelConsumerPaused(trace.source, line, true) && ! trace.resumes &&
                   ! trace.uploaded && tunnelReceiverPayloadPending(first, line, true) &&
                   lineQueuedPayloadCount(line, true) == 1 && tunnelInputBytes(first, line, true) == 1 &&
                   tunnelInputBytes(decoder, line, true) == kPartial &&
                   lineInputCost(line, true).bytes == 2 + kPartial && lineQueuedCost(line, true).bytes == 1,
               "A and the partial header must be visible only to their owners with B still parked");

    // At the first refill a reply can use one byte even with the upload blocked.
    // Deliver it before the event loop dispatches the due timer.
    tunnelHoldUpstreamInput(trace.sink, line);
    twfSetTimeMS(now + 1000);
    wloopUpdateTime(env.loop);
    tunnelPrevDownstreamPayload(trace.sink, line, bytes(line, "R", 1));
    advance(env.loop, now + 1000);
    twfRequire(trace.replies == 2 && ! trace.resumes && ! trace.uploaded,
               "a held upload stalled the reader or escaped");
    tunnelReleaseUpstreamInput(trace.sink, line);
    advance(env.loop, now + 1001);
    advance(env.loop, now + 1002);
    twfRequire(trace.uploaded == 1 && tunnelConsumerPaused(trace.source, line, true) && ! trace.resumes,
               "silent reblock during replay lost the original hold");
    tunnelReleaseUpstreamInput(trace.sink, line);
    advance(env.loop, now + 1003);
    twfRequire(trace.uploaded == 1 && ! trace.resumes, "replay took credit before the second refill");

    // B consumes one byte, the final Resume makes the remaining C bytes available.
    advance(env.loop, now + 2000);
    advance(env.loop, now + 2001);
    advance(env.loop, now + 2002);
    const bool truncated = end == kTruncated;
    twfRequire(trace.resumes == 1 && trace.uploaded == (truncated ? 2U : 3U),
               "final release lost the next read or required a fresh kick");
    if (end == kReadTail)
        closeSource(trace.source, line);
    twfRequire(! lineIsAlive(line) && trace.settlements == 1 && trace.delivered == ! truncated &&
                   trace.finishes == (unsigned) ! truncated && trace.cleanups == 1 &&
                   trace.reason == (truncated ? kLineCleanupAbort : kLineCleanupNormal),
               "terminal delivery disagrees with framing completeness");
    twfRequire(! twfComponentTimers(env.loop) && ! line->blocked_inputs && ! lineInputCost(line, true).charge &&
                   ! lineInputCost(line, false).charge,
               "work outlived close");

    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    for (uint16_t i = 0; i < count; ++i)
        tunnelOwnedChildDestroy(path[i]);
    cJSON_Delete(rate.node_settings_json);
    memoryFree(rate.type);
    if (serial)
    {
        cJSON_Delete(second.node_settings_json);
        memoryFree(second.type);
    }
    memoryFree(bgp.type);
    memoryFree(dns.type);
    twfWorkerEnvTeardown(&env);
    twfSetTimeMS(0);
}

int main(void)
{
    twfSetCase("BGP random fields");
    twfRequire(globalstateInitializeSecureRandom() && frandGlobalInit(), "random initialization failed");
    frandInit();
    run("read the rest of the header on release", false, kReadTail);
    run("close after the final read", false, kCloseAfterTail);
    run("EOF inside the final header", false, kTruncated);
    run("serial limiters preserve the final release", true, kReadTail);
    run("serial limiters preserve the final upload", true, kCloseAfterTail);
    run("serial limiters reject a partial frame", true, kTruncated);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
