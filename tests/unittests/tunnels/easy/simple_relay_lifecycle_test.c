#include "tunnel_flow_advanced.h"
/*
 * waterwall.simple_relay_lifecycle_unit
 * The same mixed-role chain carries independent normal lines and the actual
 * worker packet line. Check terminal behavior and retirement on both. A
 * separate path exercises both normal relay constructors in each direction.
 */
#include "BlackHole/interface.h"
#include "LoggerTunnel/interface.h"
#include "Template/interface.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"

static unsigned  established, finishes, upstream, downstream, pauses, resumes;
static tunnel_t *owner;

static void recordEst(tunnel_t *t, line_t *l)
{
    twfRequire(t == (l->is_packet_line ? owner : l->creator) && lineIsAlive(l), "Est missed the live owner");
    ++established;
}

static void recordFinish(tunnel_t *t, line_t *l)
{
    twfRequire(t == (l->is_packet_line ? owner : l->creator) && lineIsAlive(l), "Finish missed the live owner");
    ++finishes;
}

static void ready(tunnel_t *t, line_t *l)
{
    twfRequire(lineTunnelIsAttached(l, t), "missing receiver at Init");
}

static void recordPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++pauses;
}

static void recordResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    ++resumes;
}

static sbuf_t *makePayload(line_t *l)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(l));
    sbufAppendBytesInPlace(buf, "abc", 3);
    return buf;
}

static input_result_t echo(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    ++upstream;
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}

static input_result_t receive(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    twfRequire(t == owner && sbufGetLength(buf) == 3 && memoryCompare(sbufGetRawPtr(buf), "abc", 3) == 0,
               "relay changed payload or recipient");
    ++downstream;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void setUpOwner(void)
{
    owner = tunnelCreate(NULL, 0, 0);
    twfRequire(owner != NULL, "create owner");
    owner->fnEstD     = recordEst;
    owner->fnFinishD  = recordFinish;
    owner->fnPayloadD = receive;
    owner->fnPacketPauseD  = recordPause;
    owner->fnPacketResumeD = recordResume;
    established = finishes = upstream = downstream = pauses = resumes = 0;
}

static void testSink(bool active)
{
    setUpOwner();
    node_t observer             = nodeLoggerTunnelGet();
    node_t sink                 = nodeBlackHoleGet();
    observer.node_settings_json = cJSON_Parse("{\"mode\":\"tcp-payload-file\"}");
    sink.node_settings_json     = cJSON_Parse(active ? "{\"mode\":\"active\"}" : "{\"mode\":\"passive\"}");
    tunnel_t *logger            = observer.createHandle(&observer);
    tunnel_t *terminal          = sink.createHandle(&sink);
    twfRequire(logger && terminal, "create observer and sink");
    tunnelBind(owner, logger);
    tunnelBind(logger, terminal);
    tunnel_t       *path[] = {owner, logger, terminal};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    tunnelNextUpstreamInit(owner, packet);
    twfRequire(established == ! active && finishes == active, "incorrect packet bootstrap response");
    if (! active)
    {
        tunnelNextUpstreamPayload(owner, packet, makePayload(packet));
        tunnelPacketNextUpstreamPause(owner, packet);
        tunnelPacketNextUpstreamResume(owner, packet);
        tunnelNextUpstreamEst(owner, packet);
        tunnelNextUpstreamFinish(owner, packet);
        twfRequire(! pauses && ! resumes && ! finishes, "passive sink reflected packet control");
    }
    twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "sink retired a chain-owned line");

    line_t *l = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_UDP);
    tunnelNextUpstreamInit(owner, l);
    twfRequire(established == 2U * ! active && finishes == 2U * active, "normal sink used the packet lifecycle");
    if (! active)
    {
        twfRequire(lineTunnelIsAttached(l, terminal), "passive sink never attached");
        tunnelNextUpstreamPayload(owner, l, makePayload(l));
        tunnelHoldDownstreamInput(owner, l);
        tunnelReleaseDownstreamInput(owner, l);
        tunnelCloseFrom(owner, l);
        twfRequire(! pauses && ! resumes && ! finishes, "passive sink reflected normal control");
    }
    twfReleaseObservedLine(l);
    twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "normal retirement changed the packet line");
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    terminal->onDestroy(terminal, wwLifecycleStartupRollback());
    logger->onDestroy(logger, wwLifecycleStartupRollback());
    tunnelDestroy(owner);
    cJSON_Delete(observer.node_settings_json);
    cJSON_Delete(sink.node_settings_json);
    memoryFree(observer.type);
    memoryFree(sink.type);
}

static void testMergedSink(bool active)
{
    setUpOwner();
    node_t descriptor             = nodeBlackHoleGet();
    descriptor.node_settings_json = cJSON_Parse(active ? "{\"mode\":\"active\"}" : "{\"mode\":\"passive\"}");
    tunnel_t *sink                = descriptor.createHandle(&descriptor);
    tunnel_t *other               = tunnelCreate(NULL, 0, 0);
    twfRequire(sink && other, "create merged sink");
    other->fnEstD = recordEst;
    other->fnFinishD = recordFinish;
    tunnelBindUp(owner, sink);
    tunnelBindUp(other, sink);
    tunnel_t       *path[] = {other, sink, owner};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *a      = twfObservedLine(owner);
    line_t         *b      = twfObservedLine(other);
    tunnelNextUpstreamInit(owner, a);
    tunnelNextUpstreamInit(other, b);
    twfRequire(! sink->prev && established == 2U * ! active && finishes == 2U * active,
               "sink used a static predecessor or lost a return");
    if (! active)
    {
        tunnelCloseFrom(owner, a);
        twfRequire(! lineIsAlive(a) && lineCanStartWork(b, sink), "one source retired the second sink");
        tunnelNextUpstreamPayload(other, b, makePayload(b));
        tunnelCloseFrom(other, b);
    }
    twfReleaseObservedLine(a);
    twfReleaseObservedLine(b);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    sink->onDestroy(sink, wwLifecycleStartupRollback());
    tunnelDestroy(other);
    tunnelDestroy(owner);
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);
}

static void testRelay(bool logging)
{
    twfSetCase(logging ? "LoggerTunnel relay" : "Template relay");
    setUpOwner();
    node_t descriptor = logging ? nodeLoggerTunnelGet() : nodeTemplateGet();
    // Opaque three-byte samples are below the IPv4 minimum, so no file is created.
    if (logging)
        descriptor.node_settings_json = cJSON_Parse("{\"mode\":\"tcp-payload-file\"}");
    tunnel_t *relay = descriptor.createHandle(&descriptor);
    twfRequire(relay != NULL, "create relay");
    twfRequire((logging || tunnelGetStateSize(relay) == 0) && tunnelGetLineStateSize(relay) == 0 &&
                   relay->onLineCleanup == NULL,
               "relay reserved unnecessary protocol state or registered cleanup");
    twf_trace_t trace = {0};
    tunnel_t   *next  = twfCreateNextTunnel(&trace);
    next->fnInitU     = ready;
    next->fnPayloadU  = echo;
    tunnelBind(owner, relay);
    tunnelBind(relay, next);
    tunnel_t       *path[] = {owner, relay, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *l      = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    tunnelNextUpstreamInit(owner, l);
    twfRequire(lineCanStartWork(l, relay) && lineTunnelIsAttached(l, next), "relay missed Init");
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelPrevDownstreamEst(next, l);
        tunnelHoldDownstreamInput(owner, l);
        tunnelHoldUpstreamInput(next, l);
        twfRequire(tunnelConsumerPaused(owner, l, true) && tunnelConsumerPaused(next, l, false),
                   "relay lost bidirectional holds");
        tunnelReleaseDownstreamInput(owner, l);
        tunnelReleaseUpstreamInput(next, l);
        twfRequire(! tunnelConsumerPaused(owner, l, true) && ! tunnelConsumerPaused(next, l, false),
                   "relay retained a released hold");
        tunnelNextUpstreamPayload(owner, l, makePayload(l));
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelHoldDownstreamInput(owner, l);
        tunnelHoldUpstreamInput(next, l);
        twfRequire(tunnelConsumerPaused(owner, l, true) && tunnelConsumerPaused(next, l, false),
                   "relay lost bidirectional holds");
    }
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelReleaseDownstreamInput(owner, l);
        tunnelReleaseUpstreamInput(next, l);
        twfRequire(! tunnelConsumerPaused(owner, l, true) && ! tunnelConsumerPaused(next, l, false),
                   "relay retained a released hold");
    }
    twfRequireEqualText(trace.seq, "", "normal pressure generated packet events");
    twfRequire(established == 2 && upstream == 2 && downstream == 2 && ! pauses && ! resumes,
               "relay lost a repeated signal or payload");

    line_t *udp = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(udp), IP_PROTO_UDP);
    tunnelNextUpstreamInit(owner, udp);
    tunnelCloseFrom(next, l);
    twfRequire(finishes == 1 && ! trace.next_finish && ! l->aborting && lineCanStartWork(udp, relay),
               "downstream Finish was lost, reflected or retired the other line");
    twfReleaseObservedLine(l);
    tunnelNextUpstreamPayload(owner, udp, makePayload(udp));
    tunnelCloseFrom(owner, udp);
    twfRequire(upstream == 3 && downstream == 3 && finishes == 1 && trace.next_finish == 1 && ! udp->aborting,
               "the surviving line lost its echo or ordered upstream Finish");
    twfReleaseObservedLine(udp);
    twfChainDestroy(chain);
    relay->onDestroy(relay, wwLifecycleStartupRollback());
    tunnelDestroy(next);
    tunnelDestroy(owner);
    cJSON_Delete(descriptor.node_settings_json);
    memoryFree(descriptor.type);
}

int main(void)
{
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, 65536, 16);
    twfSetCase("active sink");
    testSink(true);
    twfSetCase("passive sink");
    testSink(false);
    twfSetCase("BlackHole accepts two distinct normal predecessors");
    testMergedSink(false);
    testMergedSink(true);
    testRelay(false);
    testRelay(true);
    twfWorkerEnvTeardown(&env);
    return 0;
}
