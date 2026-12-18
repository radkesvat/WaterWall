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

static void bridgeReceive(tunnel_t *t, line_t *line, sbuf_t *buf)
{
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
}

static void bridgeStart(tunnel_t *t, line_t *line)
{
    easyRequire(t == bridge.target && line == bridge.line, "Bridge Init used the wrong branch");
    if (! line->is_packet_line)
        tunnelPrevDownStreamEst(t, line);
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
    t->fnInitU    = bridgeTunnelUpStreamInit;
    t->fnInitD    = bridgeTunnelDownStreamInit;
    t->fnEstU     = bridgeTunnelUpStreamEst;
    t->fnEstD     = bridgeTunnelDownStreamEst;
    t->fnPayloadU = bridgeTunnelUpStreamPayload;
    t->fnPayloadD = bridgeTunnelDownStreamPayload;
    t->fnPauseU   = bridgeTunnelUpStreamPause;
    t->fnPauseD   = bridgeTunnelDownStreamPause;
    t->fnResumeU  = bridgeTunnelUpStreamResume;
    t->fnResumeD  = bridgeTunnelDownStreamResume;
    t->fnFinU     = bridgeTunnelUpStreamFinish;
    t->fnFinD     = bridgeTunnelDownStreamFinish;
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
    source->fnFinD         = bridgeFinish;
    source->fnPayloadD     = bridgeReceive;
    source->fnPayloadU     = bridgeReceive;
    target->fnInitU        = bridgeStart;
    target->fnInitD        = bridgeStart;
    target->fnFinU         = bridgeFinish;
    target->fnFinD         = bridgeFinish;
    target->fnPayloadU     = bridgeReceive;
    target->fnPayloadD     = bridgeReceive;
    target->fnPauseU       = bridgePause;
    target->fnPauseD       = bridgePause;
    target->fnResumeU      = bridgeResume;
    target->fnResumeD      = bridgeResume;
    line_t *line           = packet ? tunnelchainGetWorkerPacketLine(chain, 0) : twfObservedLine(source);
    bridge.source          = source;
    bridge.target          = target;
    bridge.line            = line;
    if (! packet)
        addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    if (! destination)
        tunnelNextUpStreamInit(source, line);
    else if (packet)
        tunnelPrevDownStreamInit(source, line);
    else
        tunnelSelectUpStreamInit(source, line, bridgeDestinationEntry(source));
    easyRequire(bridge.established == 1, "Bridge failed to establish one route");

    bridge.expected = easyPayload(splice);
    if (packet && destination)
    {
        tunnelPrevDownStreamPause(source, line);
        tunnelPrevDownStreamResume(source, line);
        tunnelPrevDownStreamPayload(source, line, bridge.expected);
    }
    else
    {
        tunnelNextUpStreamPause(source, line);
        tunnelNextUpStreamResume(source, line);
        tunnelNextUpStreamPayload(source, line, bridge.expected);
    }
    easyRequire(bridge.expected == NULL && bridge.paused == 1 && bridge.resumed == 1, "Bridge lost body or pressure");
    bridge.target   = source;
    bridge.expected = easyPayload(splice);
    if (packet && ! destination)
        tunnelNextUpStreamPayload(target, line, bridge.expected);
    else
        tunnelPrevDownStreamPayload(target, line, bridge.expected);
    easyRequire(bridge.expected == NULL, "Bridge lost the return path");

    if (packet)
    {
        bridge.target = target;
        if (destination)
            tunnelPrevDownStreamFinish(source, line);
        else
            tunnelNextUpStreamFinish(source, line);
        easyRequire(lineIsAlive(line), "Bridge retired the worker packet line");
    }
    else
    {
        bridge.target = destination ? source : target;
        tunnelCloseFrom(destination ? target : source, line, NULL);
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
