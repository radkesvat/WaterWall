#include "tunnel_flow_advanced.h"
/*
 * Covers: both Bridge orientations on managed lines and worker packet lines.
 * Checks: exact route, lifecycle, pressure and opaque ordinary/splice bytes.
 * CTest: waterwall.easy_nodes_splice_unit
 */
#include "Bridge/structure.h"
#include "easy_nodes_splice_fixture.h"
#include "fixtures/managed_lines.h"

static struct
{
    tunnel_t *source, *target;
    line_t   *line;
    sbuf_t   *expected;
    bool      splice;
    unsigned  established, paused, resumed, finished;
} bridge;

static input_result_t bridgeReceive(tunnel_t *t, line_t *line, input_t *input)
{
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
    t->fnPayloadU = bridgeTunnelUpstreamPayload;
    t->fnPayloadD = bridgeTunnelDownstreamPayload;
    t->fnPacketPauseU  = bridgeTunnelUpstreamPause;
    t->fnPacketPauseD  = bridgeTunnelDownstreamPause;
    t->fnPacketResumeU = bridgeTunnelUpstreamResume;
    t->fnPacketResumeD = bridgeTunnelDownstreamResume;
    t->fnFinishU  = bridgeTunnelUpstreamFinish;
    t->fnFinishD  = bridgeTunnelDownstreamFinish;
    return t;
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

    bridge.expected = easyPayload(splice);
    if (packet && destination)
    {
        tunnelPacketPrevDownstreamPause(source, line);
        tunnelPacketPrevDownstreamResume(source, line);
        tunnelPrevDownstreamPayload(source, line, bridge.expected);
    }
    else
    {
        if (packet)
        {
            tunnelPacketNextUpstreamPause(source, line);
            tunnelPacketNextUpstreamResume(source, line);
        }
        else
        {
            tunnelHoldDownstreamInput(source, line);
            easyRequire(tunnelConsumerPaused(target, line, false), "selected Bridge lost pressure");
            tunnelReleaseDownstreamInput(source, line);
            easyRequire(! tunnelConsumerPaused(target, line, false), "selected Bridge retained pressure");
        }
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

void testBridgeSplice(bool splice)
{
    bridgeRoute(splice, false, false);
    bridgeRoute(splice, false, true);
    if (! splice)
    {
        bridgeRoute(false, true, false);
        bridgeRoute(false, true, true);
    }
}
