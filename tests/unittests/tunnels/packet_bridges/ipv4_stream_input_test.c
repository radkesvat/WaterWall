/*
 * Actual packet/stream bridge callbacks with real worker pools and pooled lines.
 * Covers large admitted batches, incomplete storage, FIFO reentry, nested limits
 * and callback-driven carrier close. Packet lines are released only by the chain.
 * CTest: waterwall.packetstostream_input_unit, waterwall.streamtopackets_input_unit
 */
#ifdef TEST_PACKETS_TO_STREAM
#include "PacketsToStream/structure.h"
typedef packetstostream_tstate_t bridge_tstate_t;
typedef packetstostream_lstate_t bridge_lstate_t;
#else
#include "StreamToPackets/structure.h"
typedef streamtopackets_tstate_t bridge_tstate_t;
typedef streamtopackets_lstate_t bridge_lstate_t;
#endif

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"
#include "wloop_internal.h"

enum
{
    kPacketBytes = 64
};
typedef enum callback_action_e
{
    kActionNone,
    kActionInject,
    kActionByteOverflow,
    kActionChargeOverflow,
    kActionAggregateChargeOverflow,
    kActionActiveOverflow,
    kActionReplyOnLast,
    kActionClose
} callback_action_t;

typedef struct input_fixture_s
{
    twf_worker_env_t       env;
    tunnel_t              *bridge;
    tunnel_t              *prev;
    tunnel_t              *next;
    tunnel_chain_t        *chain;
    line_t                *packet_line;
    line_t                *stream_line;
    uint32_t               delivered;
    uint32_t               finishes;
    uint32_t               depth;
    uint32_t               max_depth;
    uint32_t               nested_sequence;
    uint32_t               reply_bytes;
    uint32_t               delivered_at_resume;
    uint32_t               packets_per_route;
    callback_action_t      action;
    bool                   active_overflow_armed;
} input_fixture_t;

static input_fixture_t f;

static bool readerBlocked(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    return tunnelInputGated(f.bridge, f.stream_line, false);
#else
    return tunnelInputGated(f.bridge, f.stream_line, true);
#endif
}

sbuf_t *__real_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);
sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second);

sbuf_t *__wrap_sbufAppendMerge(buffer_pool_t *pool, sbuf_t *restrict first, sbuf_t *restrict second)
{
    sbuf_t *merged = __real_sbufAppendMerge(pool, first, second);
    /* buffer_pool.c recycles the second input inside its own translation unit,
     * bypassing GNU's reuse wrapper. Mirror that consumed ownership, as the
     * existing HalfDuplex and ConnectionFisher fixtures do. */
    twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, second);
    if (! twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, second))
        twfLedgerRemember(g_twf_buffers.recycled, &g_twf_buffers.recycled_count, second, "too many merged buffers");
    if (merged != first)
    {
        twfLedgerForget(g_twf_buffers.live, &g_twf_buffers.live_count, first);
        if (! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, merged))
            twfTrackAcquired(merged);
    }
    return merged;
}

static bridge_lstate_t *parserState(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    return lineGetState(f.packet_line, f.bridge);
#else
    return lineGetState(f.stream_line, f.bridge);
#endif
}

static void receive(sbuf_t *buf)
{
#ifdef TEST_PACKETS_TO_STREAM
    tunnelPrevDownstreamPayload(f.next, f.stream_line, buf);
#else
    tunnelNextUpstreamPayload(f.prev, f.stream_line, buf);
#endif
}

static void buildPacket(uint8_t *raw, uint32_t sequence)
{
    memoryZero(raw, kPacketBytes);
    raw[0] = 0x45;
    PUT_BE16(raw + 2, kPacketBytes);
    raw[8] = 64;
    raw[9] = 253;
    PUT_BE32(raw + IP_HLEN, sequence);
    for (uint32_t i = IP_HLEN + 4; i < kPacketBytes; ++i)
        raw[i] = (uint8_t) (sequence ^ i);
}

/* A slice of an ordered, infinite sequence of complete 64-byte IPv4 packets. */
static sbuf_t *makeInput(uint32_t first_sequence, uint32_t offset, uint32_t bytes)
{
    sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, bytes, bufferpoolGetLargeBufferPadding(f.env.pool));
    sbufSetLength(buf, bytes);
    uint8_t *target = sbufGetMutablePtr(buf);
    for (uint32_t copied = 0; copied < bytes;)
    {
        uint8_t        packet[kPacketBytes];
        const uint32_t cursor = offset + copied;
        const uint32_t within = cursor % kPacketBytes;
        const uint32_t count  = min(bytes - copied, kPacketBytes - within);
        buildPacket(packet, first_sequence + cursor / kPacketBytes);
        memoryCopy(target + copied, packet + within, count);
        copied += count;
    }
    return buf;
}

static void closeCarrier(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    tunnelCloseFrom(f.next, f.stream_line);
#else
    tunnelCloseFrom(f.prev, f.stream_line);
#endif
}

static void recordFinish(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.stream_line && lineIsAlive(line), "Finish reached the wrong/dead carrier");
    ++f.finishes;
}

static bool readerPaused(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    return tunnelConsumerPaused(f.next, f.stream_line, false);
#else
    return tunnelConsumerPaused(f.prev, f.stream_line, true);
#endif
}

static void recordRelease(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.stream_line, "reader release targeted the wrong line");
    twfRequire(! readerPaused(), "reader released before replay settled");
    f.delivered_at_resume = f.delivered;
}

static void expectRelease(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    tunnel_t  *reader = f.next;
    const bool up     = false;
#else
    tunnel_t  *reader = f.prev;
    const bool up     = true;
#endif
    reader->onProtocolProgress = recordRelease;
    twfRequire(readerPaused() && tunnelNotifyPressure(reader, f.stream_line, up, false), "missing reader hold");
}

#ifdef TEST_PACKETS_TO_STREAM
static void closeAfterPacket(tunnel_t *t, line_t *line, sbuf_t *trigger)
{
    lineReuseBuffer(line, trigger);
    tunnelCloseFrom(t, line);
}
#endif

static void ignoreReady(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void drainInput(void)
{
    unsigned turns = 0;
    while (lineRunnableEventCount(f.stream_line) != 0 || lineRunnableEventCount(f.packet_line) != 0 ||
           (lineIsAlive(f.stream_line) &&
            (parserState()->read_input.draining || wloopDeferPending(&parserState()->read_input.wake))))
    {
        twfRequire(++turns < 1024, "carrier extraction stopped making progress");
        discard wloopProcessEvents(f.env.loop, 0);
    }
}

static void recordPacket(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    ++f.depth;
    f.max_depth = max(f.max_depth, f.depth);
    twfRequire(line == f.packet_line && lineIsOnCurrentWorker(line), "packet left on the wrong worker/line");
    uint8_t expected[kPacketBytes];
    buildPacket(expected, f.delivered);
    twfRequire(sbufGetLength(buf) == kPacketBytes && memoryEqual(sbufGetRawPtr(buf), expected, kPacketBytes),
               "decoded packet bytes or FIFO sequence changed");
    if (f.packets_per_route != 0)
        twfRequire(line->routing_context.peer_source_port == 3001 + f.delivered / f.packets_per_route,
                   "a deferred packet used another delivery's route");
    ++f.delivered;
    lineReuseBuffer(line, buf);

    const callback_action_t action = f.action;
    f.action                       = kActionNone;
    if (action == kActionInject)
    {
        receive(makeInput(f.nested_sequence, 0, 2 * kPacketBytes));
        twfRequire(f.delivered == 1 &&
                       lineQueuedPayloadCount(f.stream_line, false) + lineQueuedPayloadCount(f.stream_line, true) == 1,
                   "reentrant input bypassed the carrier queue");
    }
    else if (action == kActionReplyOnLast)
    {
        if (f.delivered == 1)
            f.action = action;
        else
            receive(makeInput(2, 0, f.reply_bytes));
    }
    else if (action == kActionByteOverflow)
    {
        receive(makeInput(2, 0, kIpv4StreamNestedBytes));
        twfRequire(lineIsAlive(f.stream_line), "exact nested byte limit was rejected");
        receive(makeInput(2, kIpv4StreamNestedBytes, 1));
    }
    else if (action == kActionChargeOverflow)
    {
        sbuf_t *large = twfTrackAcquired(sbufCreate(kIpv4StreamNestedCharge));
        sbufSetLength(large, kPacketBytes);
        buildPacket(sbufGetMutablePtr(large), 2);
        receive(large);
    }
    else if (action == kActionAggregateChargeOverflow)
    {
        size_t charge = 0;
        for (uint32_t i = 0;; ++i)
        {
            sbuf_t *input = makeInput(2, i, 1);
            charge += sbufGetQueueCharge(input);
            receive(input);
            if (charge > kIpv4StreamNestedCharge)
                break;
            twfRequire(lineIsAlive(f.stream_line), "nested charge limit rejected an admitted prefix");
        }
    }
    else if (action == kActionActiveOverflow)
    {
        receive(makeInput(2, 0, kIpv4StreamNestedBytes));
        f.active_overflow_armed = true;
    }
    else if (f.active_overflow_armed && f.delivered == 3)
    {
        f.active_overflow_armed = false;
        receive(makeInput(2, kIpv4StreamNestedBytes, 1));
    }
    else if (action == kActionClose)
    {
#ifdef TEST_PACKETS_TO_STREAM
        sbuf_t *trigger = bufferpoolGetSmallBuffer(f.env.pool);
        sbufSetLength(trigger, 1);
        *sbufGetMutablePtr(trigger) = 'C';
        tunnelNextUpstreamPayload(f.bridge, f.stream_line, trigger);
#else
        f.prev->fnEstD = tunnelCloseFrom;
        tunnelPrevDownstreamEst(f.bridge, f.stream_line);
#endif
        twfRequire(lineIsAlive(f.stream_line), "a different line nested inside a packet delivery");
    }
    --f.depth;
}

static void fixtureSetupWithProtocol(uint8_t protocol)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetupWithSmallBuffers(&f.env, 8192, kMaxAllowedPacketLength, 0);
    f.bridge = tunnelCreate(NULL, sizeof(bridge_tstate_t), sizeof(bridge_lstate_t));
    f.prev   = tunnelCreate(NULL, 0, 0);
    f.next   = tunnelCreate(NULL, 0, 0);
    twfRequire(f.bridge != NULL && f.prev != NULL && f.next != NULL, "failed to create fixture tunnels");
    tunnelBind(f.prev, f.bridge);
    tunnelBind(f.bridge, f.next);
    tunnel_t *path[] = {f.prev, f.bridge, f.next};
    f.chain          = twfChainCreate(path, 3, true);
    f.packet_line    = tunnelchainGetWorkerPacketLine(f.chain, 0);
#ifdef TEST_PACKETS_TO_STREAM
    discard protocol;
    f.prev->fnPayloadD      = recordPacket;
    f.prev->fnPacketResumeD = ignoreReady;
    f.next->fnPayloadU      = closeAfterPacket;
    f.next->fnInitU         = ignoreReady;
    f.next->fnFinishU       = recordFinish;
    f.bridge->fnInitU       = packetstostreamTunnelUpstreamInit;
    f.bridge->fnPayloadD    = packetstostreamTunnelDownstreamPayload;
    f.bridge->onLineCleanup = packetstostreamRetireOutputLine;
    f.bridge->onProtocolProgress = packetstostreamProgress;
    f.bridge->fnFinishD     = packetstostreamTunnelDownstreamFinish;
    bridge_tstate_t *ts     = tunnelGetState(f.bridge);
    ts->transport_offer     = kAddressContextTransportBoth;
    tunnelNextUpstreamInit(f.prev, f.packet_line);
    discard wloopProcessEvents(f.env.loop, 0);
    f.stream_line = parserState()->line;
    twfRequire(f.stream_line != NULL, "the owner did not open a carrier");
    lineRef(f.stream_line);
    parserState()->recreation_queued = true; /* This fixture has no reconnect producer. */
#else
    f.next->fnPayloadU      = recordPacket;
    f.prev->fnFinishD       = recordFinish;
    f.prev->fnEstD          = ignoreReady;
    f.bridge->fnInitU       = streamtopacketsTunnelUpstreamInit;
    f.bridge->fnPayloadU    = streamtopacketsTunnelUpstreamPayload;
    f.bridge->onLineCleanup = streamtopacketsRetireLine;
    f.bridge->onProtocolProgress = streamtopacketsProgress;
    f.bridge->fnFinishU     = streamtopacketsTunnelUpstreamFinish;
    twfRequire(streamtopacketsOwnershipInitialize(tunnelGetState(f.bridge)), "failed to initialize source registry");
    f.stream_line = twfObservedLine(f.prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(f.stream_line), protocol);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.stream_line), protocol);
    tunnelNextUpstreamInit(f.prev, f.stream_line);
#endif
}

static void fixtureSetup(void)
{
    fixtureSetupWithProtocol(IP_PROTO_TCP);
}

static void fixtureTeardown(void)
{
    if (lineIsAlive(f.stream_line))
        closeCarrier();
    twfRequireLineStateZeroed(f.stream_line, f.bridge, "normal carrier retained node state after close");
    twfReleaseObservedLine(f.stream_line);
#ifdef TEST_PACKETS_TO_STREAM
    packetstostreamTunnelOnWorkerStop(f.bridge, 0, wwLifecycleProcessShutdown());
#else
    streamtopacketsOwnershipDestroy(f.bridge);
#endif
    twfRequireNoLeakedBuffers();
    twfChainDestroy(f.chain);
    tunnelDestroy(f.bridge);
    tunnelDestroy(f.prev);
    tunnelDestroy(f.next);
    twfWorkerEnvTeardown(&f.env);
}

static void testLargeBatch(uint32_t bytes)
{
    twfSetCase("large valid delivery drains every complete IPv4 packet");
    fixtureSetup();
    receive(makeInput(0, 0, bytes));
    twfRequire(f.delivered < bytes / kPacketBytes && readerPaused(),
               "the parser did not stop its producer before yielding");
    drainInput();
    twfRequire(! readerPaused(), "the parser did not release its own hold once");
    twfRequireEqualU32(f.delivered, bytes / kPacketBytes, "large valid delivery was discarded or truncated");
    twfRequire(bufferstreamGetLength(&parserState()->read_stream) == 0, "complete delivery retained bytes");
    twfRequire(! parserState()->read_input.draining && lineIsAlive(f.stream_line), "complete batch left a drain/close");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void testThresholdWithPartial(void)
{
    twfSetCase("128 KiB delivery completes an earlier partial packet before applying retention limits");
    fixtureSetup();
    receive(makeInput(0, 0, IP_HLEN));
    twfRequire(f.delivered == 0, "partial packet was delivered");
    receive(makeInput(0, IP_HLEN, 128U * 1024U));
    drainInput();
    twfRequire(f.delivered == 2048 && bufferstreamGetLength(&parserState()->read_stream) == IP_HLEN,
               "combined threshold delivery lost complete packets or its tail");
    receive(makeInput(2048, IP_HLEN, kPacketBytes - IP_HLEN));
    drainInput();
    twfRequireEqualU32(f.delivered, 2049, "threshold tail did not complete");
    fixtureTeardown();
}

static void testLargeTail(void)
{
    twfSetCase("a tiny incomplete suffix releases a large delivery allocation");
    fixtureSetup();
    receive(makeInput(0, 0, 1024U * 1024U + 3));
    drainInput();
    twfRequire(f.delivered == 16384 && bufferstreamGetLength(&parserState()->read_stream) == 3,
               "large delivery lost packets or incomplete suffix");
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(f.env.pool, 3, bufferpoolGetLargeBufferPadding(f.env.pool), &fit),
               "tiny incomplete allocation was unrepresentable");
    twfRequire(bufferstreamGetCharge(&parserState()->read_stream) <=
                   max((size_t) kIpv4StreamIncompleteCharge, fit.allocation_charge),
               "tiny suffix pinned the large input allocation");
    receive(makeInput(16384, 3, kPacketBytes - 3));
    drainInput();
    twfRequireEqualU32(f.delivered, 16385, "compacted tail bytes did not complete the next packet");
    fixtureTeardown();
}

static void testNestedFifo(void)
{
    twfSetCase("nested input waits behind all older bytes without recursive packet callbacks");
    fixtureSetup();
    f.action          = kActionInject;
    f.nested_sequence = 4800;
    receive(makeInput(0, 0, 300U * 1024U));
    drainInput();
    twfRequire(f.delivered == 4802 && f.max_depth == 1, "nested delivery reordered, recursed or disappeared");
    fixtureTeardown();
}

static void testReaderGate(uint32_t partial)
{
    twfSetCase(partial ? "a partial final packet unblocks its own continuation"
                       : "a normal carrier gates in-flight reads until the parser resumes");
    fixtureSetup();
    receive(makeInput(0, 0, 2 * kPacketBytes + partial));
    expectRelease();
    twfRequire(readerBlocked(), "carrier Pause left the reader input open");
    receive(makeInput(2, partial, 2 * kPacketBytes - partial));
    twfRequire(! ipv4streamInputHasPending(&parserState()->read_input) &&
                   linePayloadParked(f.stream_line, false) + linePayloadParked(f.stream_line, true) == 1,
               "an in-flight read left WW for the busy parser");
    drainInput();
    twfRequire(f.delivered == 4 && f.delivered_at_resume == 4 && ! readerPaused() && ! readerBlocked(),
               "replay duplicated or released the reader hold too early");
    fixtureTeardown();
}

static void testNestedRefusal(callback_action_t action)
{
    twfSetCase(action == kActionByteOverflow              ? "nested logical bytes refuse carrier"
               : action == kActionChargeOverflow          ? "nested allocation charge refuses carrier"
               : action == kActionAggregateChargeOverflow ? "nested aggregate charge refuses carrier"
                                                          : "active nested input remains charged");
    fixtureSetup();
    // The packet route is independent of the carrier route. Exercise the
    // charged parser FIFO used for reads which must capture both here.
    f.packet_line->routing_context.peer_source_port = 3001;
    f.action                                        = action;
    receive(makeInput(0, 0, 2 * kPacketBytes));
    drainInput();
    const uint32_t expected = action == kActionActiveOverflow ? 3 : 1;
    twfRequire(f.delivered == expected && f.max_depth == 1, "refused nested input allowed further packet callbacks");
    twfRequire(! lineIsAlive(f.stream_line) && f.finishes == 1,
               "nested refusal did not finish the carrier exactly once");
    twfRequire(lineIsAlive(f.packet_line), "nested refusal destroyed the persistent packet line");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void testCloseDuringDelivery(void)
{
    twfSetCase("closing the carrier in the first packet callback stops the admitted batch");
    fixtureSetup();
    f.action = kActionClose;
    receive(makeInput(0, 0, 300U * 1024U));
    drainInput();
    twfRequire(f.delivered == 1 && ! lineIsAlive(f.stream_line), "decode continued after carrier close");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void testLastPacketFeedback(uint32_t bytes)
{
    twfSetCase("a final packet's queued input retains the existing parser hold");
    fixtureSetup();
    f.action      = kActionReplyOnLast;
    f.reply_bytes = bytes;
    receive(makeInput(0, 0, 2 * kPacketBytes));
    expectRelease();
    drainInput();
    twfRequire(f.delivered == 2 + bytes / kPacketBytes && ! readerPaused() && f.delivered_at_resume == f.delivered,
               "reader Resume overtook queued feedback from the last packet");
    fixtureTeardown();
}

static void testDeferredRoutes(bool reentry)
{
    twfSetCase(reentry ? "reentrant carrier input follows packet route restoration"
                       : "each partial drain and queued read preserve its packet route");
    fixtureSetup();
    f.packets_per_route                             = 2;
    f.packet_line->routing_context.peer_source_port = 3001;
    if (reentry)
    {
        f.action          = kActionInject;
        f.nested_sequence = 2;
        wloopEnterOperation();
    }
    receive(makeInput(0, 0, 2 * kPacketBytes));
    f.packet_line->routing_context.peer_source_port = 3002;
    if (reentry)
    {
        // The first packet's callback sees 3001. Its nested carrier read
        // must wait for WW to restore the packet line before parser entry.
        wloopLeaveOperation(f.env.loop);
        if (! f.delivered)
            discard wloopProcessEvents(f.env.loop, 0);
    }
    else
        receive(makeInput(2, 0, 2 * kPacketBytes));
    twfRequire(! readerBlocked() && ipv4streamInputHasPending(&parserState()->read_input),
               "a routed packet batch lost the independent route snapshot");
    f.packet_line->routing_context.peer_source_port = 5000;
    drainInput();
    twfRequire(f.delivered == 4 && f.packet_line->routing_context.peer_source_port == 5000,
               "packet snapshots leaked into the live route");
    fixtureTeardown();
}

static void testDeferredChargeRefusal(void)
{
    twfSetCase("an oversized backing allocation cannot survive the delivery frame");
    fixtureSetup();
    sbuf_t *buf = twfTrackAcquired(sbufCreate(kIpv4StreamDeferredCharge));
    sbufSetLength(buf, 2 * kPacketBytes);
    uint8_t *raw = sbufGetMutablePtr(buf);
    buildPacket(raw, 0);
    buildPacket(raw + kPacketBytes, 1);
    receive(buf);
    twfRequire(! lineIsAlive(f.stream_line) && f.finishes == 1, "an overcharged outer batch remained deferred");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void testEmptyInput(void)
{
    twfSetCase("empty deliveries do not retain their allocations or parser entries");
    fixtureSetup();
    for (unsigned i = 0; i < 4; ++i)
    {
        sbuf_t *empty = bufferpoolGetBestFit(f.env.pool, 1024U * 1024U, 0);
        sbufSetLength(empty, 0);
        receive(empty);
    }
    twfRequire(f.delivered == 0 && bufferstreamGetEntryCount(&parserState()->read_stream) == 0 &&
                   bufferstreamGetCharge(&parserState()->read_stream) == 0 && ! parserState()->read_input.draining,
               "empty input retained state or emitted a packet");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

#ifndef TEST_PACKETS_TO_STREAM
static void testDatagramReadBurst(void)
{
    twfSetCase("a UDP receive burst fits before the first packet ownership recheck");
    fixtureSetupWithProtocol(IP_PROTO_UDP);
    f.packets_per_route = 1;
    /* A paused UdpListener drops the next datagram. Fill the small ring,
     * then wrap and grow it on the next burst before the deferred drain. */
    for (unsigned count = 16; count <= 17; ++count)
    {
        const uint32_t first = f.delivered;
        for (unsigned i = 0; i < count; ++i)
        {
            twfRequire(! readerPaused(), "reader pressure discarded a short UDP burst");
            f.packet_line->routing_context.peer_source_port = (uint16_t) (3001 + first + i);
            receive(makeInput(first + i, 0, kPacketBytes));
        }
        twfRequire(f.delivered == first && ! readerPaused(), "UDP burst bypassed ownership or filled the parser");
        drainInput();
        twfRequire(f.delivered == first + count && ! readerPaused(), "UDP burst was reordered or spuriously resumed");
    }
    twfRequire(ipv4stream_batch_queue_t_capacity(&parserState()->read_input.pending) == 0,
               "a drained UDP burst retained an oversized ring");
    fixtureTeardown();

    twfSetCase("UDP reader pauses at either high watermark and resumes after ordered drain");
    for (unsigned charge = 0; charge < 2; ++charge)
    {
        fixtureSetupWithProtocol(IP_PROTO_UDP);
        receive(makeInput(0, 0, kPacketBytes));
        uint32_t expected = 1;
        if (charge != 0)
        {
            sbuf_t *large = twfTrackAcquired(sbufCreate(kIpv4StreamNestedCharge / 2));
            sbufSetLength(large, kPacketBytes);
            buildPacket(sbufGetMutablePtr(large), expected++);
            receive(large);
        }
        else
        {
            const uint32_t bytes = kIpv4StreamNestedBytes / 4;
            receive(makeInput(expected, 0, bytes));
            expected += bytes / kPacketBytes;
            twfRequire(! readerPaused(), "UDP reads paused below both high watermarks");
            receive(makeInput(expected, 0, bytes));
            expected += bytes / kPacketBytes;
        }
        twfRequire(readerPaused(), "a loaded UDP input queue failed to pause");
        drainInput();
        twfRequire(f.delivered == expected && ! readerPaused(),
                   "UDP backlog lost bytes or released the reader hold incorrectly");
        fixtureTeardown();
    }

    twfSetCase("TCP still pauses immediately behind deferred input");
    fixtureSetup();
    receive(makeInput(0, 0, kPacketBytes));
    receive(makeInput(1, 0, kPacketBytes));
    twfRequire(readerPaused(), "TCP queued input did not pause reads");
    drainInput();
    twfRequire(f.delivered == 2 && ! readerPaused(), "TCP did not release its queued read hold");
    fixtureTeardown();
}
#endif

int main(void)
{
#ifndef TEST_PACKETS_TO_STREAM
    testDatagramReadBurst();
#endif
    testLargeBatch(300U * 1024U);
    testLargeBatch(1024U * 1024U);
    testLargeBatch(128U * 1024U);
    testThresholdWithPartial();
    testLargeTail();
    testNestedFifo();
    testReaderGate(0);
    testReaderGate(IP_HLEN);
    testNestedRefusal(kActionByteOverflow);
    testNestedRefusal(kActionChargeOverflow);
    testNestedRefusal(kActionAggregateChargeOverflow);
    testNestedRefusal(kActionActiveOverflow);
    testCloseDuringDelivery();
    testLastPacketFeedback(kPacketBytes);
    testLastPacketFeedback(300U * 1024U);
    testDeferredRoutes(false);
    testDeferredRoutes(true);
    testDeferredChargeRefusal();
    testEmptyInput();
    puts("ipv4_stream_input_test: all checks passed");
    return 0;
}
