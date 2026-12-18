/*
 * waterwall.simple_relay_lifecycle_unit
 * The same mixed-role chain carries independent normal lines and the actual
 * worker packet line. Check terminal behavior and retirement on both. A
 * separate Template path exercises the normal callbacks in each direction.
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
    twfRequire(t == (l->is_packet_line ? owner : l->dispatch_owner) && lineIsAlive(l), "Est missed the live owner");
    ++established;
}

static void recordFinish(tunnel_t *t, line_t *l)
{
    twfRequire(t == (l->is_packet_line ? owner : l->dispatch_owner) && lineIsAlive(l), "Finish missed the live owner");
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

static void echo(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ++upstream;
    tunnelPrevDownStreamPayload(t, l, buf);
}

static void receive(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    twfRequire(t == owner && sbufGetLength(buf) == 3 && memoryCompare(sbufGetRawPtr(buf), "abc", 3) == 0,
               "relay changed payload or recipient");
    ++downstream;
    lineReuseBuffer(l, buf);
}

static void setUpOwner(void)
{
    owner = tunnelCreate(NULL, 0, 0);
    twfRequire(owner != NULL, "create owner");
    owner->fnEstD     = recordEst;
    owner->fnFinD     = recordFinish;
    owner->fnPayloadD = receive;
    owner->fnPauseD   = recordPause;
    owner->fnResumeD  = recordResume;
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
    tunnelNextUpStreamInit(owner, packet);
    twfRequire(established == ! active && finishes == active, "incorrect packet bootstrap response");
    if (! active)
    {
        tunnelNextUpStreamPayload(owner, packet, makePayload(packet));
        tunnelNextUpStreamEst(owner, packet);
        tunnelNextUpStreamFinish(owner, packet);
        twfRequire(finishes == 0, "passive sink reflected packet Finish");
    }
    twfRequire(lineIsAlive(packet) && twfLineRefCount(packet) == 1, "sink retired a chain-owned line");

    line_t *l = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_UDP);
    tunnelNextUpStreamInit(owner, l);
    twfRequire(established == 2U * ! active && finishes == 2U * active, "normal sink used the packet lifecycle");
    if (! active)
    {
        twfRequire(lineTunnelIsAttached(l, terminal), "passive sink never attached");
        tunnelNextUpStreamPayload(owner, l, makePayload(l));
        tunnelCloseFrom(owner, l, NULL);
        twfRequire(finishes == 0, "sink reflected normal Finish");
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
    other->fnFinD = recordFinish;
    tunnelBindUp(owner, sink);
    tunnelBindUp(other, sink);
    tunnel_t       *path[] = {other, sink, owner};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *a      = twfObservedLine(owner);
    line_t         *b      = twfObservedLine(other);
    tunnelNextUpStreamInit(owner, a);
    tunnelNextUpStreamInit(other, b);
    twfRequire(! sink->prev && established == 2U * ! active && finishes == 2U * active,
               "sink used a static predecessor or lost a return");
    if (! active)
    {
        tunnelCloseFrom(owner, a, NULL);
        twfRequire(! lineIsAlive(a) && lineCanStartWork(b, sink), "one source retired the second sink");
        tunnelNextUpStreamPayload(other, b, makePayload(b));
        tunnelCloseFrom(other, b, NULL);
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

static void testRelay(void)
{
    setUpOwner();
    node_t    descriptor = nodeTemplateGet();
    tunnel_t *relay      = descriptor.createHandle(&descriptor);
    tunnel_t *next       = tunnelCreate(NULL, 0, 0);
    twfRequire(relay && next, "create Template path");
    next->fnInitU    = ready;
    next->fnPayloadU = echo;
    next->fnPauseU   = recordPause;
    next->fnResumeU  = recordResume;
    tunnelBind(owner, relay);
    tunnelBind(relay, next);
    tunnel_t       *path[] = {owner, relay, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *l      = twfObservedLine(owner);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(l), IP_PROTO_TCP);
    tunnelNextUpStreamInit(owner, l);
    twfRequire(lineTunnelIsAttached(l, next), "Template missed Init");
    /* Make release of even the placeholder reservation observable. */
    memorySet(lineGetState(l, relay), 0x55, relay->lstate_size);
    for (unsigned i = 0; i < 2; ++i)
    {
        tunnelPrevDownStreamEst(next, l);
        tunnelNextUpStreamPause(owner, l);
        tunnelPrevDownStreamPause(next, l);
        tunnelNextUpStreamResume(owner, l);
        tunnelPrevDownStreamResume(next, l);
        tunnelNextUpStreamPayload(owner, l, makePayload(l));
    }
    twfRequire(established == 2 && upstream == 2 && downstream == 2 && pauses == 4 && resumes == 4,
               "Template lost a repeated signal or payload");
    tunnelCloseFrom(next, l, NULL);
    twfRequire(finishes == 1, "Template lost downstream Finish");
    twfReleaseObservedLine(l);
    twfChainDestroy(chain);
    relay->onDestroy(relay, wwLifecycleStartupRollback());
    tunnelDestroy(next);
    tunnelDestroy(owner);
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
    TEST_RUN_CASE(testRelay);
    twfWorkerEnvTeardown(&env);
    return 0;
}
