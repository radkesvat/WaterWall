/*
 * Actual packet/stream bridge callbacks with real worker pools and pooled lines.
 * Covers large admitted batches, incomplete storage, ordered reentry, line budgets
 * and callback-driven carrier close. Packet lines are released only by the chain.
 * CTest: waterwall.packetstostream_input_unit, waterwall.streamtopackets_input_unit
 */
#ifdef TEST_PACKETS_TO_STREAM
#include "PacketsToStream/structure.h"
typedef packetstostream_tstate_t bridge_tstate_t;
typedef packetstostream_lstate_t bridge_lstate_t;
static const bool                kReadUpstream = false;
#else
#include "StreamToPackets/structure.h"
typedef streamtopackets_tstate_t bridge_tstate_t;
typedef streamtopackets_lstate_t bridge_lstate_t;
static const bool                kReadUpstream = true;
#endif

#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"
#include "net/udp_ingress.h"
#include "wloop_internal.h"

enum
{
    kPacketBytes = 64
};
typedef enum callback_action_e
{
    kActionNone,
    kActionInject,
    kActionReplyOnLast,
    kActionClose
} callback_action_t;

typedef struct input_fixture_s
{
    twf_worker_env_t  env;
    tunnel_t         *bridge;
    tunnel_t         *prev;
    tunnel_t         *next;
    tunnel_chain_t   *chain;
    line_t           *packet_line;
    line_t           *stream_line;
    uint32_t          delivered;
    uint32_t          finishes;
    uint32_t          depth;
    uint32_t          max_depth;
    uint32_t          nested_sequence;
    uint32_t          reply_bytes;
    uint32_t          delivered_at_resume;
    callback_action_t action;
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
    raw[9] = 253; // Opaque IP protocol with no transport ports.
    PUT_BE32(raw + 12, 0x0a000001U + sequence);
    PUT_BE32(raw + 16, 0xc0000201U + sequence);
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
static input_result_t closeAfterPacket(tunnel_t *t, line_t *line, input_t *input)
{
    inputDrop(input);
    tunnelCloseFrom(t, line);
    return kInputReady;
}
#endif

static void ignoreReady(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static bool readerPending(void)
{
    if (! lineIsAlive(f.stream_line))
        return false;
#ifdef TEST_PACKETS_TO_STREAM
    return tunnelWakePending(&parserState()->read_wake) || tunnelFinishIsDeferred(f.bridge, f.stream_line);
#else
    return wloopDeferPending(&parserState()->read_input.wake) || tunnelFinishIsDeferred(f.bridge, f.stream_line);
#endif
}

static size_t unreadBytes(void)
{
    return tunnelInputBytes(f.bridge, f.stream_line, kReadUpstream);
}

static void drainInput(void)
{
    unsigned turns = 0;
    while (lineRunnableEventCount(f.stream_line) != 0 || lineRunnableEventCount(f.packet_line) != 0 || readerPending())
    {
        // StreamToPackets rechecks each decoded frame on the packet worker
        // before publication. A maximum read can contain 16,384 test frames.
        twfRequire(++turns < 2 * kTunnelPayloadHandoffBytes / kPacketBytes,
                   "carrier extraction stopped making progress");
        discard wloopProcessEvents(f.env.loop, 0);
    }
}

static input_result_t recordPacket(tunnel_t *t, line_t *line, input_t *incoming)
{
    twfRequire(inputHasItem(incoming) && ! inputStream(incoming), "packet received a stream cursor");
    sbuf_t *buf = inputTake(incoming);
    discard t;
    ++f.depth;
    f.max_depth = max(f.max_depth, f.depth);
    twfRequire(line == f.packet_line && lineIsOnCurrentWorker(line), "packet left on the wrong worker/line");
#ifdef TEST_PACKETS_TO_STREAM
    // This sink is the packet line's only consumer. WW has already dequeued this packet.
    twfRequire(lineRunnableEventCount(line) < kIpv4StreamTurnPackets, "more than one packet batch was outstanding");
#endif
    uint8_t expected[kPacketBytes];
    buildPacket(expected, f.delivered);
    twfRequire(sbufGetLength(buf) == kPacketBytes && memoryEqual(sbufGetRawPtr(buf), expected, kPacketBytes),
               "decoded packet bytes or FIFO sequence changed");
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
    return kInputReady;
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
    ts->transport_offer          = protocol == IP_PROTO_TCP ? kAddressContextTransportTcp : kAddressContextTransportUdp;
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
    f.bridge->fnPayloadU         = streamtopacketsTunnelUpstreamPayload;
    f.bridge->onLineCleanup      = streamtopacketsRetireLine;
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
    drainInput();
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
    twfRequire(unreadBytes() == 0, "complete delivery retained bytes");
    twfRequire(! readerPending() && lineIsAlive(f.stream_line), "complete batch left a drain/close");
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
    twfRequire(f.delivered == 2048 && unreadBytes() == IP_HLEN,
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
    twfRequire(f.delivered == 16384 && unreadBytes() == 3, "large delivery lost packets or incomplete suffix");
    buffer_pool_fit_t fit;
    twfRequire(bufferpoolQueryBestFit(f.env.pool, 3, bufferpoolGetLargeBufferPadding(f.env.pool), &fit),
               "tiny incomplete allocation was unrepresentable");
    twfRequire(lineInputCost(f.stream_line, kReadUpstream).charge <=
                   max((size_t) (128U << 10), fit.allocation_charge + tunnelInputSegmentSize()),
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
    twfRequire(linePayloadParked(f.stream_line, kReadUpstream) &&
                   lineQueuedPayloadCount(f.stream_line, kReadUpstream) == 1,
               "an in-flight read left WW for the busy parser");
    drainInput();
    twfRequire(f.delivered == 4 && f.delivered_at_resume == 4 && ! readerPaused() && ! readerBlocked(),
               "replay duplicated or released the reader hold too early");
    fixtureTeardown();
}

static void testPartialBodyAtTurnLimit(void)
{
    twfSetCase("a complete IPv4 header alone does not justify another parser turn");
    fixtureSetup();
#ifdef TEST_PACKETS_TO_STREAM
    // The first complete packet spends the initial publication turn.
    receive(makeInput(0, 0, kPacketBytes + IP_HLEN));
    twfRequire(f.delivered == 1, "the packet preceding the partial body was lost");
#else
    // These headers lack checksums. Rejection spends the inspection turn
    // without leaving a packet awaiting a generation check.
    bridge_tstate_t *ts         = tunnelGetState(f.bridge);
    ts->packet_validation_level = kStreamToPacketsPacketValidationHard;
    receive(makeInput(0, 0, kIpv4StreamTurnPackets * kPacketBytes + IP_HLEN));
    twfRequire(! f.delivered, "an invalid packet passed hard validation");
#endif
    twfRequire(unreadBytes() == IP_HLEN && ! readerPaused() && ! readerBlocked() && ! readerPending(),
               "an incomplete body blocked the only source of its next bytes");
    closeCarrier();
    drainInput();
    twfRequire(! lineIsAlive(f.stream_line) && f.stream_line->aborting && lineIsAlive(f.packet_line),
               "EOF with a missing packet body did not fail only the carrier");
    fixtureTeardown();
}

static void testCombinedBudget(bool charge)
{
    twfSetCase(charge ? "queued and delivered frames share one storage budget"
                      : "queued and delivered frames share one logical byte ceiling");
    fixtureSetup();
    receive(makeInput(0, 0, 2 * kPacketBytes + 1));
    twfRequire(readerBlocked() && unreadBytes() == kPacketBytes + 1, "the parser did not retain the unread tail in WW");
    const buffer_budget_cost_t retained = lineInputCost(f.stream_line, kReadUpstream);
    sbuf_t                    *queued   = makeInput(2, 1, kPacketBytes - 1);
    const buffer_budget_cost_t cost     = bufferbudgetGetCost(queued);
    const size_t               total    = retained.charge + cost.charge + tunnelQueuedEventSize();
    const size_t               bytes    = retained.bytes + cost.bytes;
    buffer_budget_t            budget;
    bufferbudgetInit(&budget, (buffer_budget_cost_t) {charge ? SIZE_MAX : bytes, charge ? total : SIZE_MAX});
    twfRequire(lineTryRebindBudget(f.bridge, f.stream_line, kReadUpstream, &budget, SIZE_MAX),
               "failed to transfer retained storage");
    receive(queued);
    buffer_budget_cost_t usage = bufferbudgetGetUsage(&budget);
    twfRequire(usage.bytes == bytes && usage.charge == total && linePayloadParked(f.stream_line, kReadUpstream),
               "exact-fit queued read did not preserve the retained charge");
    receive(makeInput(3, 0, 1));
    twfRequire(! lineIsAlive(f.stream_line) && f.stream_line->aborting && ! f.finishes,
               "an over-budget read did not abort only its carrier");
    twfRequire(lineIsAlive(f.packet_line), "carrier refusal destroyed the persistent packet line");
    bufferbudgetAssertEmpty(&budget);
    fixtureTeardown();
}

static void testFinishDuringYield(bool truncated)
{
    twfSetCase(truncated ? "Finish publishes complete IPv4 frames before aborting a truncated tail"
                         : "Finish drains a yielded read across worker turns");
    fixtureSetup();
    const unsigned frames = 2 * kIpv4StreamTurnPackets + 3;
    receive(makeInput(0, 0, frames * kPacketBytes + (truncated ? IP_HLEN : 0)));
    twfRequire(readerBlocked() && f.delivered < frames, "EOF missed the active reader hold");
    closeCarrier();
    drainInput();
    twfRequire(f.delivered == frames && ! lineIsAlive(f.stream_line) && f.stream_line->aborting == truncated,
               "EOF lost or duplicated a complete packet or mishandled truncation");
    twfRequire(! lineInputCost(f.stream_line, kReadUpstream).charge && lineIsAlive(f.packet_line),
               "carrier termination leaked WW ownership or closed the worker packet line");
    fixtureTeardown();
}

static void testCloseDuringDelivery(void)
{
    twfSetCase("a close from the first packet callback drains already admitted IPv4 frames");
    fixtureSetup();
    f.action = kActionClose;
    receive(makeInput(0, 0, 300U * 1024U));
    drainInput();
    twfRequire(f.delivered == 4800 && ! lineIsAlive(f.stream_line) && ! f.stream_line->aborting,
               "carrier close lost or repeated complete frames");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

#ifdef TEST_PACKETS_TO_STREAM
static void testFinishWithPendingPacket(uint8_t protocol, bool aborting)
{
    twfSetCase(aborting ? "Abort cancels the carrier drain waiting on a packet"
                        : "Finish waits for the first packet before decoding another batch");
    fixtureSetupWithProtocol(protocol);
    const unsigned frames = 2 * kIpv4StreamTurnPackets + 3;
    wloopEnterOperation();
    receive(makeInput(0, 0, frames * kPacketBytes));
    closeCarrier();
    twfRequire(! f.delivered && lineRunnableEventCount(f.packet_line) == 1 &&
                   tunnelFinishIsDeferred(f.bridge, f.stream_line),
               "Finish ran ahead of the first packet");
    if (protocol == IP_PROTO_TCP)
        twfRequire(unreadBytes() == (frames - 1) * kPacketBytes, "Finish removed the unread suffix from the carrier");
    if (aborting)
        tunnelFailLine(f.bridge, f.stream_line);
    wloopLeaveOperation(f.env.loop);
    drainInput();
    twfRequire(f.delivered == (aborting ? 1 : frames) && ! lineIsAlive(f.stream_line) &&
                   f.stream_line->aborting == aborting && lineIsAlive(f.packet_line),
               "carrier termination lost a submitted packet or published canceled input");
    twfRequire(! lineInputCost(f.stream_line, false).charge && ! parserState()->record,
               "carrier termination retained pending input");
    fixtureTeardown();
}
#endif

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

static void testDeferredPackets(bool reentry)
{
    twfSetCase(reentry ? "reentrant carrier input follows earlier packet bytes"
                       : "each partial drain and queued read preserve packet endpoints");
    fixtureSetup();
    if (reentry)
    {
        f.action          = kActionInject;
        f.nested_sequence = 2;
    }
    wloopEnterOperation();
    receive(makeInput(0, 0, 2 * kPacketBytes));
    twfRequire(readerBlocked(), "a draining parser left the carrier gate open");
    if (! reentry)
        receive(makeInput(2, 0, 2 * kPacketBytes));
    wloopLeaveOperation(f.env.loop);
    drainInput();
    twfRequire(f.delivered == 4 && f.max_depth == 1 && ! readerBlocked() && ! readerPaused(),
               "deferred packet delivery recursed, lost input or stranded the reader");
    fixtureTeardown();
}

static void testDeferredCompaction(void)
{
    twfSetCase("an oversized backing allocation cannot survive the delivery frame");
    fixtureSetup();
    sbuf_t *buf = twfTrackAcquired(sbufCreate(32U << 20));
    sbufSetLength(buf, 2 * kPacketBytes);
    uint8_t *raw = sbufGetMutablePtr(buf);
    buildPacket(raw, 0);
    buildPacket(raw + kPacketBytes, 1);
    receive(buf);
    twfRequire(lineIsAlive(f.stream_line) && readerBlocked() &&
                   lineInputCost(f.stream_line, kReadUpstream).charge < (1U << 20),
               "WW did not compact the oversized outer batch");
    drainInput();
    twfRequire(f.delivered == 2 && ! readerPaused(), "compaction lost a complete frame");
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
    twfRequire(f.delivered == 0 && ! tunnelInputHasItem(f.bridge, f.stream_line, kReadUpstream) &&
                   lineInputCost(f.stream_line, kReadUpstream).charge == 0 && ! readerPending(),
               "empty input retained state or emitted a packet");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void testRecordBoundaries(void)
{
    twfSetCase("a partial IPv4 packet cannot consume bytes from the next UDP datagram");
    fixtureSetupWithProtocol(IP_PROTO_UDP);
    receive(makeInput(0, 0, kPacketBytes - 1));
    receive(makeInput(0, kPacketBytes - 1, 1));
    receive(makeInput(0, 0, 0));
    drainInput();
    twfRequire(! f.delivered && ! unreadBytes() && ! readerBlocked(), "a truncated record leaked into the next item");
    receive(makeInput(0, 0, 2 * kPacketBytes));
    drainInput();
    twfRequire(f.delivered == 2 && ! readerBlocked(), "the next datagram lost complete IP packets");
    fixtureTeardown();
}

#ifndef TEST_PACKETS_TO_STREAM
static void testDatagramReadBurst(void)
{
    twfSetCase("a pending packet pauses UDP ingress while already submitted datagrams stay in order");
    fixtureSetupWithProtocol(IP_PROTO_UDP);
    for (unsigned count = 16; count <= 17; ++count)
    {
        const uint32_t first = f.delivered;
        receive(makeInput(first, 0, kPacketBytes));
        expectRelease();
        // A socket observing the hold discards the new arrival. A decoder
        // already processing an admitted batch can still submit its suffix.
        udp_ingress_t *ingress = NULL;
        udpIngressReceive(&ingress,
                          f.stream_line,
                          f.prev,
                          true,
                          makeInput(UINT16_MAX, 0, kPacketBytes),
                          NULL,
                          0,
                          tunnelNextUpstreamPayload);
        twfRequire(! ingress && ! tunnelPayloadPending(f.stream_line, true), "held socket retained a fresh datagram");
        for (unsigned i = 1; i < count; ++i)
            receive(makeInput(first + i, 0, kPacketBytes));
        twfRequire(f.delivered == first && readerPaused() && lineQueuedPayloadCount(f.stream_line, true) == count - 1,
                   "UDP burst bypassed ownership or left the WW queue");
        drainInput();
        twfRequire(f.delivered == first + count && f.delivered_at_resume == f.delivered && ! readerPaused() &&
                       ! lineInputCost(f.stream_line, true).charge,
                   "UDP burst was reordered or resumed before publication");
    }
    const unsigned first = f.delivered;
    for (unsigned i = 0; i < 2; ++i)
        receive(makeInput(first + i * 512, 0, 512 * kPacketBytes));
    twfRequire(readerPaused() && linePayloadParked(f.stream_line, true), "coalesced UDP input bypassed the hold");
    drainInput();
    twfRequire(f.delivered == first + 1024 && ! readerPaused(), "coalesced datagrams lost a packet");
    fixtureTeardown();
}

static void testPublicationTurn(uint8_t protocol)
{
    twfSetCase("one worker turn publishes a whole batch of packets from a read");
    enum
    {
        kTurns = 3
    };
    fixtureSetupWithProtocol(protocol);
    receive(makeInput(0, 0, kTurns * kIpv4StreamTurnPackets * kPacketBytes));
    for (unsigned turn = 1; turn <= kTurns; ++turn)
    {
        discard wloopProcessEvents(f.env.loop, 0);
        twfRequireEqualU32(f.delivered, turn * kIpv4StreamTurnPackets, "a turn published the wrong number of packets");
    }
    drainInput();
    twfRequire(f.delivered == kTurns * kIpv4StreamTurnPackets && ! readerPaused() && ! unreadBytes(),
               "the last turn kept bytes or the reader hold");
    fixtureTeardown();
}

static void testFinishWithQueuedDatagram(void)
{
    twfSetCase("UDP Finish waits for a queued datagram and drains all its packets");
    fixtureSetupWithProtocol(IP_PROTO_UDP);
    const unsigned tail = kIpv4StreamTurnPackets + 1;
    receive(makeInput(0, 0, kPacketBytes));
    receive(makeInput(1, 0, tail * kPacketBytes));
    twfRequire(! f.delivered && tunnelInputAwaitingResume(f.bridge, f.stream_line, true) &&
                   ! tunnelInputHasItem(f.bridge, f.stream_line, true) &&
                   lineQueuedPayloadCount(f.stream_line, true) == 1,
               "the first record did not keep its successor queued during publication");

    closeCarrier();
    twfRequire(! tunnelFinishIsDeferred(f.bridge, f.stream_line) && linePayloadParked(f.stream_line, true),
               "Finish passed the queued datagram");
    // Publishing the first packet lets the empty retry admit the last
    // datagram. Finish now owns its remaining publication turns.
    discard wloopProcessEvents(f.env.loop, 0);
    twfRequire(f.delivered == 1 && tunnelFinishIsDeferred(f.bridge, f.stream_line) &&
                   ! lineQueuedPayloadCount(f.stream_line, true),
               "Finish failed to take over the last datagram after replay");
    drainInput();
    twfRequire(f.delivered == 1 + tail && ! lineIsAlive(f.stream_line) && ! f.stream_line->aborting && ! f.finishes &&
                   ! lineInputCost(f.stream_line, true).charge && lineIsAlive(f.packet_line),
               "UDP close lost a packet, leaked input or reflected Finish");
    fixtureTeardown();
}
#endif

int main(void)
{
#ifdef TEST_PACKETS_TO_STREAM
    testFinishWithPendingPacket(IP_PROTO_TCP, false);
    testFinishWithPendingPacket(IP_PROTO_TCP, true);
    testFinishWithPendingPacket(IP_PROTO_UDP, false);
    testFinishWithPendingPacket(IP_PROTO_UDP, true);
#else
    testDatagramReadBurst();
    testFinishWithQueuedDatagram();
    testPublicationTurn(IP_PROTO_TCP);
    testPublicationTurn(IP_PROTO_UDP);
#endif
    testLargeBatch(300U * 1024U);
    testLargeBatch(1024U * 1024U);
    testLargeBatch(128U * 1024U);
    testThresholdWithPartial();
    testLargeTail();
    testNestedFifo();
    testReaderGate(0);
    testReaderGate(IP_HLEN);
    testPartialBodyAtTurnLimit();
    testCombinedBudget(false);
    testCombinedBudget(true);
    testFinishDuringYield(false);
    testFinishDuringYield(true);
    testRecordBoundaries();
    testCloseDuringDelivery();
    testLastPacketFeedback(kPacketBytes);
    testLastPacketFeedback(300U * 1024U);
    testDeferredPackets(false);
    testDeferredPackets(true);
    testDeferredCompaction();
    testEmptyInput();
    puts("ipv4_stream_input_test: all checks passed");
    return 0;
}
