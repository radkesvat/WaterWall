#include "tunnel_flow_advanced.h"
/*
 * Covers: both Bridge orientations on managed lines and worker packet lines.
 * Checks: exact route, inline packet delivery, ordering, lifecycle, pressure and opaque ordinary/splice bytes.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "Bridge/structure.h"
#include "easy_nodes_splice_fixture.h"
#include "fixtures/managed_lines.h"
#include "wloop_internal.h"

static struct
{
    tunnel_t *source, *target;
    line_t   *line;
    sbuf_t   *expected;
    uint64_t  original_time;
    bool      splice;
    unsigned  established, paused, resumed, finished, relayed;
} bridge;

static input_result_t bridgeReceive(tunnel_t *t, line_t *line, input_t *input)
{
    if (bridge.relayed)
        easyRequire(inputTimeUS(input) == bridge.original_time, "Bridge changed the original arrival time");
    sbuf_t *buf = inputTake(input);
    easyRequire(t == bridge.target && line == bridge.line && buf == bridge.expected,
                "Bridge changed the endpoint, line or buffer");
    easyRequire(sbufIsSplice(buf) == bridge.splice && (! bridge.splice || sbufGetResidentPrefixLength(buf) == 3),
                "Bridge changed splice representation");
    uint8_t bytes[7];
    easyRequire(sbufGetLength(buf) == sizeof(bytes), "Bridge changed payload length");
    sbufReadRangeToMemory(buf, bytes, sizeof(bytes));
    easyRequire(memoryEqual(bytes, "prebody", sizeof(bytes)), "Bridge changed payload bytes");
    bridge.expected = NULL;
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void bridgeStart(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.target && line == bridge.line, "Bridge Init used the wrong branch");
    if (! line->is_packet_line)
        tunnelPrevDownstreamEst(t, line);
    else
        ++bridge.established;
}

static void bridgeEst(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.source && line == bridge.line, "Bridge Est missed the line creator");
    ++bridge.established;
}

static void bridgePause(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.target && line == bridge.line, "Bridge Pause changed route");
    ++bridge.paused;
}

static void bridgeResume(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.target && line == bridge.line, "Bridge Resume changed route");
    easyRequire(bridge.paused == 1 && bridge.expected != NULL, "Bridge reordered Pause, Resume and Payload");
    ++bridge.resumed;
}

static void bridgeFinish(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.target && line == bridge.line, "Bridge reflected or misrouted Finish");
    ++bridge.finished;
}

static tunnel_t *fixtureBridge(void)
{
    static node_t node = {.type = (char *) "Bridge", .flags = kNodeFlagSupportsSplice};
    tunnel_t     *t    = tunnelCreate(&node, sizeof(bridge_tstate_t), 0);
    easyRequire(t != NULL, "create Bridge");
    t->fnInitU    = bridgeTunnelUpstreamInit;
    t->fnInitD    = bridgeTunnelDownstreamInit;
    t->fnEstU     = bridgeTunnelUpstreamEst;
    t->fnEstD     = bridgeTunnelDownstreamEst;
    t->fnPayloadU      = bridgeTunnelPayload;
    t->fnPayloadD      = bridgeTunnelPayload;
    t->fnPacketPauseU  = bridgeTunnelUpstreamPause;
    t->fnPacketPauseD  = bridgeTunnelDownstreamPause;
    t->fnPacketResumeU = bridgeTunnelUpstreamResume;
    t->fnPacketResumeD = bridgeTunnelDownstreamResume;
    t->fnFinishU  = bridgeTunnelUpstreamFinish;
    t->fnFinishD  = bridgeTunnelDownstreamFinish;
    return t;
}

static input_result_t bridgeEcho(tunnel_t *t, line_t *line, input_t *input)
{
    easyRequire(t == bridge.target && line == bridge.line, "echo missed paired endpoint");
    bridge.target = bridge.source;
    // Even reusing this exact buffer, the endpoint is sending a reply.
    if (t->next)
        tunnelNextUpstreamPayload(t, line, inputTake(input));
    else
        tunnelPrevDownstreamPayload(t, line, inputTake(input));
    easyRequire(bridge.expected && lineRunnableEventCount(line) == 1, "reply crossed the pair recursively");
    return kInputReady;
}

static void bridgePacketBatch(tunnel_t *source, line_t *line, bool destination)
{
    TunnelPayloadSender send = destination ? tunnelPrevDownstreamPayload : tunnelNextUpstreamPayload;
    // Keep the worker boundary open so a queued packet cannot look like an inline delivery.
    wloopEnterOperation();
    for (unsigned i = 0; i < 256; ++i)
    {
        bridge.expected = easyPayload(false);
        send(source, line, bridge.expected);
        easyRequire(bridge.expected == NULL && ! lineRunnableEventCount(line), "Bridge queued an idle packet");
    }

    if (destination)
    {
        tunnelPacketPrevDownstreamPause(source, line);
        tunnelPacketPrevDownstreamResume(source, line);
    }
    else
    {
        tunnelPacketNextUpstreamPause(source, line);
        tunnelPacketNextUpstreamResume(source, line);
    }
    bridge.expected = easyPayload(false);
    send(source, line, bridge.expected);
    easyRequire(! bridge.paused && ! bridge.resumed && bridge.expected, "packet passed queued Bridge controls");
    wloopLeaveOperation(getCurrentWorkerLoop());
}

static void bridgeRoute(bool splice, bool packet, bool destination)
{
    memoryZero(&bridge, sizeof(bridge));
    bridge.splice    = splice;
    tunnel_t *source = tunnelCreate(NULL, 0, 0);
    tunnel_t *target = tunnelCreate(NULL, 0, 0);
    easyRequire(source != NULL && target != NULL, "create Bridge endpoints");
    tunnel_t *a = fixtureBridge(), *b = fixtureBridge();
    ((bridge_tstate_t *) tunnelGetState(a))->pair_tun = b;
    ((bridge_tstate_t *) tunnelGetState(b))->pair_tun = a;
    if (destination)
    {
        tunnelBind(a, source);
        tunnelBind(b, target);
    }
    else
    {
        tunnelBind(source, a);
        tunnelBind(target, b);
    }
    tunnel_t       *path[] = {source, a, b, target};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), packet);
    source->fnEstD         = bridgeEst;
    source->fnFinishD      = bridgeFinish;
    source->fnPayloadD     = bridgeReceive;
    source->fnPayloadU     = bridgeReceive;
    target->fnInitU        = bridgeStart;
    target->fnInitD        = bridgeStart;
    target->fnFinishU      = bridgeFinish;
    target->fnFinishD      = bridgeFinish;
    target->fnPayloadU     = bridgeReceive;
    target->fnPayloadD     = bridgeReceive;
    target->fnPacketPauseU  = bridgePause;
    target->fnPacketPauseD  = bridgePause;
    target->fnPacketResumeU = bridgeResume;
    target->fnPacketResumeD = bridgeResume;
    line_t *line           = packet ? tunnelchainGetWorkerPacketLine(chain, 0) : twfObservedLine(source);
    bridge.source          = source;
    bridge.target          = target;
    bridge.line            = line;
    if (! packet)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    if (! destination)
        tunnelNextUpstreamInit(source, line);
    else if (packet)
        tunnelPrevDownstreamInit(source, line);
    else
        tunnelSelectUpstreamInit(source, line, bridgeDestinationEntry(source));
    easyRequire(bridge.established == 1, "Bridge failed to establish one route");

    if (packet)
        bridgePacketBatch(source, line, destination);
    else
    {
        bridge.expected = easyPayload(splice);
        tunnelHoldDownstreamInput(source, line);
        easyRequire(tunnelConsumerPaused(target, line, false), "selected Bridge lost pressure");
        tunnelReleaseDownstreamInput(source, line);
        easyRequire(! tunnelConsumerPaused(target, line, false), "selected Bridge retained pressure");
        tunnelNextUpstreamPayload(source, line, bridge.expected);
    }
    easyRequire(bridge.expected == NULL && bridge.paused == packet && bridge.resumed == packet,
                "Bridge lost body or pressure");
    bridge.target   = source;
    bridge.expected = easyPayload(splice);
    if (packet && ! destination)
        tunnelNextUpstreamPayload(target, line, bridge.expected);
    else
        tunnelPrevDownstreamPayload(target, line, bridge.expected);
    easyRequire(bridge.expected == NULL, "Bridge lost the return path");

    if (packet)
    {
        bridge.target = target;
        if (destination)
            target->fnPayloadU = bridgeEcho;
        else
            target->fnPayloadD = bridgeEcho;
        bridge.expected = easyPayload(false);
        if (destination)
            tunnelPrevDownstreamPayload(source, line, bridge.expected);
        else
            tunnelNextUpstreamPayload(source, line, bridge.expected);
        easyRequire(bridge.target == source && ! bridge.expected, "packet echo missed the return path");
        bridge.target = target;
        if (destination)
            tunnelPrevDownstreamFinish(source, line);
        else
            tunnelNextUpstreamFinish(source, line);
        easyRequire(lineIsAlive(line), "Bridge retired the worker packet line");
    }
    else
    {
        bridge.target = destination ? source : target;
        tunnelCloseFrom(destination ? target : source, line);
        twfReleaseObservedLine(line);
    }
    easyRequire(bridge.finished == 1, "Bridge missed or duplicated Finish");
    twfChainDestroy(chain);
    for (unsigned i = 0; i < ARRAY_SIZE(path); ++i)
        tunnelDestroy(path[i]);
}

static input_result_t bridgeReturnHop(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    ++bridge.relayed;
    bridge.original_time = inputTimeUS(input);
    inputForward(input);
    easyRequire(bridge.expected != NULL && lineRunnableEventCount(line) == 1, "packet reentered an active Bridge");
    return kInputReady;
}

static void bridgePacketReturn(void)
{
    // source -> A -> relay -> B -> target. A turns the packet downstream at B's
    // predecessor. The relay can run inline, but its next downstream hop is A again.
    memoryZero(&bridge, sizeof(bridge));
    tunnel_t *source = tunnelCreate(NULL, 0, 0);
    tunnel_t *relay  = packettunnelCreate(NULL, 0, 0);
    tunnel_t *target = tunnelCreate(NULL, 0, 0);
    easyRequire(source && relay && target, "create Bridge return path");
    tunnel_t *a = fixtureBridge(), *b = fixtureBridge();
    ((bridge_tstate_t *) tunnelGetState(a))->pair_tun = b;
    ((bridge_tstate_t *) tunnelGetState(b))->pair_tun = a;
    relay->fnPayloadD                                 = bridgeReturnHop;
    target->fnInitU                                   = bridgeStart;
    target->fnPayloadU                                = bridgeReceive;
    tunnel_t *path[]                                  = {source, a, relay, b, target};
    for (unsigned i = 1; i < ARRAY_SIZE(path); ++i)
        tunnelBind(path[i - 1], path[i]);
    tunnel_chain_t *chain = twfChainCreate(path, ARRAY_SIZE(path), true);
    line_t         *line  = tunnelchainGetWorkerPacketLine(chain, 0);
    bridge.target         = target;
    bridge.line           = line;
    tunnelNextUpstreamInit(source, line);
    easyRequire(bridge.established == 1, "Bridge return path missed Init");
    bridge.expected = easyPayload(false);
    wloopEnterOperation();
    tunnelNextUpstreamPayload(source, line, bridge.expected);
    easyRequire(bridge.relayed == 1 && bridge.expected, "Bridge did not reach the idle relay inline");
    wloopLeaveOperation(getCurrentWorkerLoop());
    easyRequire(! bridge.expected && ! lineRunnableEventCount(line), "Bridge return path did not drain");
    twfChainDestroy(chain);
    for (unsigned i = 0; i < ARRAY_SIZE(path); ++i)
        tunnelDestroy(path[i]);
}

void testBridgeSplice(bool splice)
{
    bridgeRoute(splice, false, false);
    bridgeRoute(splice, false, true);
    if (! splice)
    {
        bridgeRoute(false, true, false);
        bridgeRoute(false, true, true);
        bridgePacketReturn();
    }
}
