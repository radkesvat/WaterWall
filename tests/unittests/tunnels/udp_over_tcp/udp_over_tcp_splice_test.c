/* Real private-pipe framing, UDP boundaries, immediate initialization,
 * reentrant input/close and allocation refusal. Oracle reads are excluded from
 * the measured parser/encoder reads. No kernel UDP-send or throughput claims.
 * CTest: waterwall.udpovertcp{client,server}_{splice,no_splice}_unit
 */
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/protocols/splice_source.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#ifdef TEST_UOT_SERVER
#include "UdpOverTcpServer/interface.h"
#include "UdpOverTcpServer/structure.h"
#define nodeGet         nodeUdpOverTcpServerGet
#define nodeCreate      udpovertcpserverTunnelCreate
#define encode(t, l, b) tunnelDownstreamPayload(t, l, b)
#define decode(t, l, b) tunnelUpstreamPayload(t, l, b)
static const bool decode_upstream = true;
#else
#include "UdpOverTcpClient/interface.h"
#include "UdpOverTcpClient/structure.h"
#define nodeGet         nodeUdpOverTcpClientGet
#define nodeCreate      udpovertcpclientTunnelCreate
#define encode(t, l, b) tunnelUpstreamPayload(t, l, b)
#define decode(t, l, b) tunnelDownstreamPayload(t, l, b)
static const bool decode_upstream = false;
#endif

#include <unistd.h>

static twf_worker_env_t env;
static node_t           metadata;
static tunnel_t        *node, *prev, *next;
static tunnel_chain_t  *chain;
static line_t          *line;
static uint8_t          wire[256 * 1024], plain[kTunnelPayloadHandoffBytes];
static size_t           wire_length, plain_length, measured_reads;
static uint32_t         datagrams[256];
static unsigned         wire_calls, plain_calls, inits, finishes;
static bool             measuring, require_splice, close_output, inject_encode, inject_decode;
static bool             pause_output, startup_payload, startup_pause, close_init;
static bool             inject_large_decode, withhold_est;
static bool             queue_ranges, pipe_ranges;
static uint8_t          expected_source_protocol;
static sbuf_t          *expected_identity;

ssize_t __real_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes);
ssize_t __wrap_read(int fd, void *destination, size_t bytes)
{
    ssize_t result = __real_read(fd, destination, bytes);
    if (measuring && result > 0)
        measured_reads += (size_t) result;
    return result;
}

static sbuf_t *ordinary(const void *data, uint32_t length)
{
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, length, 128);
    sbufSetLength(buf, length);
    if (length != 0)
        memoryCopy(sbufGetMutablePtr(buf), data, length);
    return buf;
}

#if WW_HAVE_SPLICE
static sbuf_t *pipeBytes(const void *data, uint32_t length, uint32_t prefix)
{
    sbuf_t *buf;
    if (prefix <= 128)
        buf = bufferpoolGetSpliceBuffer(env.pool);
    else
    {
        buf = twfTrackAcquired(sbufCreateSplice((uint16_t) (prefix + 128)));
        twfRequire(testSpliceSourceInitPipe(buf) == 0, "create resident-prefix pipe");
        buf->flags |= kSbufFlagSplice;
    }
    twfRequire(buf != NULL && prefix <= length, "create splice input");
    const uint32_t body = length - prefix;
    twfRequire(write(sbufSpliceMetadata(buf).pipefd[1], (const uint8_t *) data + prefix, body) == (ssize_t) body,
               "populate exclusive pipe");
    buf->capacity = buf->initial_headroom + body;
    sbufSetLength(buf, body);
    sbufShiftLeft(buf, prefix);
    memoryCopy(sbufGetMutablePtr(buf), data, prefix);
    return buf;
}
#endif

static sbuf_t *input(const void *data, uint32_t length, bool splice, uint32_t prefix)
{
#if WW_HAVE_SPLICE
    if (splice)
        return pipeBytes(data, length, prefix);
#else
    discard splice;
    discard prefix;
#endif
    return ordinary(data, length);
}

static void finish(tunnel_t *t, line_t *l)
{
    discard t;
    twfRequire(lineIsAlive(l), "retired endpoint received Finish");
    ++finishes;
}

static void est(tunnel_t *t, line_t *l)
{
    discard t;
    if (startup_payload)
        encode(node, l, ordinary("early", 5));
}

static void init(tunnel_t *t, line_t *l)
{
    ++inits;
    const address_context_t *source = lineGetSourceAddressContext(l);
    twfRequire(source->proto_tcp == (expected_source_protocol == IP_PROTO_TCP) &&
                   source->proto_udp == (expected_source_protocol == IP_PROTO_UDP) && ! source->proto_icmp &&
                   ! source->proto_packet,
               "UdpOverTcp changed the borrowed line's source protocol");
    const address_context_t *destination = lineGetDestinationAddressContext(l);
#ifdef TEST_UOT_SERVER
    twfRequire(destination->proto_udp && ! destination->proto_tcp && ! destination->proto_icmp &&
                   ! destination->proto_packet,
               "backend Init did not receive UDP destination protocol");
#else
    twfRequire(destination->proto_tcp && ! destination->proto_udp && ! destination->proto_icmp &&
                   ! destination->proto_packet,
               "carrier Init did not receive TCP destination protocol");
#endif
    if (close_init)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    if (startup_pause)
        tunnelHoldPressure(next, l, true);
    if (! withhold_est)
        tunnelPrevDownstreamEst(t, l);
    twfRequire(wire_calls == 0 && (! startup_pause || tunnelConsumerPaused(prev, l, true)),
               "Est reentered Init or pressure was delayed");
}

static input_result_t captureWire(tunnel_t *t, line_t *l, input_t *input)
{
    twfRequire(inputStream(input) != NULL, "the encoded carrier lost its TCP input kind");
    sbuf_t        *buf    = inputTake(input);
    const uint32_t length = sbufGetLength(buf);
    ++wire_calls;
    if (expected_identity != NULL)
        twfRequire(buf == expected_identity, "encoder replaced a complete opaque datagram");
    if (require_splice)
        twfRequire(sbufIsSplice(buf), "encoder materialized a feasible body");
    twfRequire(length <= sizeof(wire) - wire_length, "encoded capture overflow");
    const bool saved = measuring;
    measuring        = false;
    sbufReadRangeToMemory(buf, wire + wire_length, length);
    measuring = saved;
    wire_length += length;
    lineReuseBuffer(l, buf);
    if (pause_output)
    {
#ifdef TEST_UOT_SERVER
        tunnelHoldPressure(prev, l, false);
#else
        tunnelHoldPressure(next, l, true);
#endif
    }
    if (inject_encode)
    {
        inject_encode = false;
        encode(node, l, ordinary("nested", 6));
    }
    if (close_output)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

static input_result_t capturePlain(tunnel_t *t, line_t *l, input_t *incoming)
{
    twfRequire(inputStream(incoming) == NULL, "a decoded datagram acquired a stream cursor");
    sbuf_t *buf = inputTake(incoming);
    if (require_splice)
        twfRequire(sbufIsSplice(buf), "decoder materialized a feasible body");
    const uint32_t length = sbufGetLength(buf);
    twfRequire(length <= sizeof(plain) - plain_length && plain_calls < 256, "decoded capture overflow");
    datagrams[plain_calls++] = length;
    const bool saved         = measuring;
    measuring                = false;
    sbufReadRangeToMemory(buf, plain + plain_length, length);
    measuring = saved;
    plain_length += length;
    lineReuseBuffer(l, buf);
    if (queue_ranges)
    {
        twfRequire(lineGetDestinationAddressContext(l)->port == 53, "decoded datagram changed logical endpoint");
        if (plain_calls == 1)
        {
            // The first range ends with C's header. Its body waits in the second range.
            const uint8_t ranges[] = {0, 1, 'B', 0, 1, 'C'};
            decode(node, l, input(ranges, 5, pipe_ranges, 0));
#ifdef TEST_UOT_SERVER
            tunnelHoldPressure(prev, l, false);
#else
            tunnelHoldPressure(next, l, true);
#endif
            decode(node, l, input(ranges + 5, 1, pipe_ranges, 0));
            twfRequire(plain_calls == 1 && lineRunnableEventCount(l) == 2,
                       "stream decoder reentered before its active callback returned");
        }
        else
        {
            twfRequire((tunnelConsumerPaused(prev, l, true) || tunnelConsumerPaused(next, l, false)) && length == 1,
                       "a queued delivery overtook Pause or changed datagram boundaries");
        }
    }
    if (pause_output)
    {
#ifdef TEST_UOT_SERVER
        tunnelHoldPressure(next, l, true);
#else
        tunnelHoldPressure(prev, l, false);
#endif
    }
    if (inject_decode)
    {
        inject_decode          = false;
        const uint8_t nested[] = {0, 1, 'N'};
        decode(node, l, ordinary(nested, sizeof(nested)));
    }
    if (inject_large_decode)
    {
        inject_large_decode     = false;
        const uint8_t nested[]  = {0, 1, 'N'};
        sbuf_t       *oversized = bufferpoolGetBestFit(env.pool, (4U << 20) + 1, 128);
        memoryCopy(sbufGetMutablePtr(oversized), nested, sizeof(nested));
        sbufSetLength(oversized, sizeof(nested));
        const size_t retained = tunnelInputBytes(node, l, decode_upstream);
        decode(node, l, oversized);
        twfRequire(plain_calls == 1 && tunnelInputBytes(node, l, decode_upstream) == retained &&
                       lineRunnableEventCount(l) == 1,
                   "queued input entered the active reader");
    }
    if (close_output)
        tunnelCloseFrom(t, l);
    return kInputReady;
}

static void setup(uint8_t source_protocol)
{
    expected_source_protocol = source_protocol;
    wire_length = plain_length = measured_reads = 0;
    wire_calls = plain_calls = inits = finishes = 0;
    measuring = require_splice = close_output = inject_encode = inject_decode = pause_output = false;
    inject_large_decode                                                                      = false;
    expected_identity                                                                        = NULL;
    twfWorkerEnvSetupWithBufferSizes(&env, 8192, 1024, 128, 65536, 65536);
    metadata = nodeGet();
    twfRequire(metadata.flags == kNodeFlagSupportsSplice && metadata.required_padding_left == 2,
               "incorrect UdpOverTcp capability or padding");
    node = nodeCreate(&metadata);
    prev = tunnelCreate(NULL, 0, 0);
    next = tunnelCreate(NULL, 0, 0);
    twfRequire(node != NULL && prev != NULL && next != NULL, "construct UdpOverTcp fixture");
    tunnelBind(prev, node);
    tunnelBind(node, next);
    tunnel_t *path[]       = {prev, node, next};
    chain                  = twfChainCreate(path, ARRAY_SIZE(path), false);
    chain->supports_splice = WW_HAVE_SPLICE;
    prev->fnFinishD = next->fnFinishU = finish;
    next->fnInitU               = init;
    prev->fnEstD                      = est;
#ifdef TEST_UOT_SERVER
    prev->fnPayloadD = captureWire;
    next->fnPayloadU = capturePlain;
#else
    prev->fnPayloadD = capturePlain;
    next->fnPayloadU = captureWire;
#endif
    line = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), source_protocol);
    addresscontextSetPort(lineGetDestinationAddressContext(line), 53);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(prev, line);
}

static void checkInitialized(void)
{
    twfRequire(inits == 1, "next Init was deferred until payload arrival");
    twfRequire(wire_calls == 0 && wire_length == 0, "Init emitted protocol bytes");
    twfRequire(! linePrefersOrdinaryReadUpstream(line) && ! linePrefersOrdinaryReadDownstream(line),
               "UdpOverTcp disabled carrier splice");
}

static void teardown(void)
{
    startup_payload = startup_pause = close_init = withhold_est = false;
    if (lineIsAlive(line))
        tunnelCloseFrom(prev, line);
    twfRequireLineStateZeroed(line, node, "UdpOverTcp retained line state");
    twfRequireEqualU32(twfLineRefCount(line), 1, "UdpOverTcp leaked a line reference");
    twfReleaseObservedLine(line);
    twfRequireNoLeakedBuffers();
    twfChainDestroy(chain);
    tunnelDestroy(node);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    memoryFree(metadata.type);
    twfWorkerEnvTeardown(&env);
}

static void expectEncoded(const uint8_t *expected, uint32_t length)
{
    uint32_t position = 0, consumed = 0;
    while (position < wire_length)
    {
        twfRequire(wire_length - position >= 2, "incomplete encoded header");
        const uint32_t bytes = ((uint32_t) wire[position] << 8) | wire[position + 1];
        position += 2;
        twfRequire(bytes <= 65505 && bytes <= wire_length - position && bytes <= length - consumed,
                   "invalid encoded length");
        twfRequire(memcmp(wire + position, expected + consumed, bytes) == 0, "encoder changed byte order");
        consumed += bytes;
        position += bytes;
    }
    twfRequire(consumed == length, "encoder lost payload bytes");
}

static void testOpaqueEncode(uint8_t source_protocol, bool splice, uint32_t prefix)
{
    twfSetCase("opaque datagram encoder ignores source metadata and preserves body and prefix");
    setup(source_protocol);
    checkInitialized();
    const uint8_t data[] = "one intact payload";
    sbuf_t       *buf    = input(data, sizeof(data), splice, prefix);
    expected_identity    = buf;
    require_splice       = splice && WW_HAVE_SPLICE;
    measuring            = true;
    encode(node, line, buf);
    twfRequire(measured_reads == 0 && wire_calls == 1, "opaque encoder consumed body or split datagram");
    expectEncoded(data, sizeof(data));
    teardown();
}

static void testDecode(uint8_t source_protocol, bool splice, uint32_t prefix, bool fragmented)
{
    twfSetCase("mixed framed input retains datagram boundaries across fragmented headers");
    setup(source_protocol);
    checkInitialized();
    const uint8_t data[] = {0, 3, 'a', 'b', 'c', 0, 4, 'd', 'e', 'f', 'g'};
    require_splice       = splice && WW_HAVE_SPLICE;
    measuring            = true;
    if (fragmented)
    {
        decode(node, line, ordinary(data, 1));
        decode(node, line, input(data + 1, 4, splice, 0));
        decode(node, line, input(data + 5, sizeof(data) - 5, splice, 0));
    }
    else
        decode(node, line, input(data, sizeof(data), splice, prefix));
    twfRequire(plain_calls == 2 && datagrams[0] == 3 && datagrams[1] == 4 && plain_length == 7 &&
                   memcmp(plain, "abcdefg", 7) == 0,
               "decoder combined, split or changed datagrams");
    const size_t expected_reads = splice && WW_HAVE_SPLICE ? (fragmented ? 3 : 4 - prefix) : 0;
    twfRequire(measured_reads == expected_reads, "decoder read more than framing headers");
    teardown();
}

static void testReentrantDecode(void)
{
    twfSetCase("coalesced input completes after Pause and precedes nested input");
    setup(IP_PROTO_UDP);
    checkInitialized();
    const uint8_t data[] = {0, 0, 0, 1, 'A', 0, 1, 'B'};
    inject_decode = pause_output = true;
    decode(node, line, ordinary(data, sizeof(data)));
    twfRequire(plain_calls == 4 && datagrams[0] == 0 && plain_length == 3 && memcmp(plain, "ABN", 3) == 0 &&
                   (tunnelConsumerPaused(prev, line, true) || tunnelConsumerPaused(next, line, false)),
               "Pause stopped admitted frames or nested input overtook their suffix");
    teardown();
}

static void testLargeDecode(void)
{
    twfSetCase("drain complete coalesced frames before checking incomplete storage");
    setup(IP_PROTO_UDP);
    checkInitialized();
    uint8_t data[3 * (60000 + 2)];
    for (unsigned i = 0; i < 3; ++i)
    {
        data[i * 60002]     = 60000 >> 8;
        data[i * 60002 + 1] = 60000 & 255;
        memset(data + i * 60002 + 2, (int) ('A' + i), 60000);
    }
    decode(node, line, ordinary(data, sizeof(data)));
    twfRequire(lineIsAlive(line) && plain_calls == 3 && plain_length == 180000, "valid coalesced input was rejected");
    for (unsigned i = 0; i < 3; ++i)
        twfRequire(datagrams[i] == 60000 && plain[i * 60000] == 'A' + i && plain[(i + 1) * 60000 - 1] == 'A' + i,
                   "large coalesced datagram boundary changed");
    teardown();
}

static void testEmptyDatagrams(bool splice)
{
    twfSetCase("empty datagrams use two length bytes each, including before and after a nonempty datagram");
    setup(IP_PROTO_UDP);
    checkInitialized();
    const uint8_t byte = 0;
    encode(node, line, input("", 0, splice, 0));
    encode(node, line, input("", 0, splice, 0));
    encode(node, line, input(&byte, 1, splice, 0));
    encode(node, line, input("", 0, splice, 0));
    const uint8_t expected[] = {0, 0, 0, 0, 0, 1, byte, 0, 0};
    twfRequire(wire_calls == 4 && wire_length == sizeof(expected) && memcmp(wire, expected, sizeof(expected)) == 0,
               "encoder lost an empty datagram or changed its length prefix");

    decode(node, line, input(wire, 1, splice, 0));
    decode(node, line, input("", 0, splice, 0));
    twfRequire(plain_calls == 0, "partial prefix or empty TCP input emitted a datagram");
    decode(node, line, input(wire + 1, sizeof(expected) - 1, splice, 0));
    twfRequire(lineIsAlive(line) && inits == 1 && finishes == 0, "empty datagram changed the line lifecycle");
    twfRequire(plain_calls == 4 && datagrams[0] == 0 && datagrams[1] == 0 && datagrams[2] == 1 && datagrams[3] == 0 &&
                   plain_length == 1 && plain[0] == byte,
               "decoder lost an empty datagram or confused it with a one-byte zero payload");
    teardown();
}

static void testDeferredRanges(void)
{
    twfSetCase("UDP over TCP keeps each decoded range behind earlier input and pressure");
    for (unsigned splice = 0; splice <= WW_HAVE_SPLICE; ++splice)
    {
        setup(IP_PROTO_TCP);
        queue_ranges          = true;
        pipe_ranges           = splice;
        const uint8_t first[] = {0, 1, 'A'};
        decode(node, line, ordinary(first, sizeof(first)));
        queue_ranges = false;
        twfRequire(lineIsAlive(line) && plain_calls == 3 &&
                       (tunnelConsumerPaused(prev, line, true) || tunnelConsumerPaused(next, line, false)) &&
                       plain_length == 3 && memcmp(plain, "ABC", 3) == 0 &&
                       lineGetDestinationAddressContext(line)->port == 53,
                   "deferred frame delivery changed the route or lost a datagram");
        teardown();
    }
}

static void testAdmission(void)
{
    twfSetCase("a queued datagram in a large allocation follows the current delivery");
    setup(IP_PROTO_UDP);
    checkInitialized();
    inject_large_decode       = true;
    const uint8_t coalesced[] = {0, 1, 'A', 0, 1, 'B'};
    decode(node, line, ordinary(coalesced, sizeof(coalesced)));
    twfRequire(lineIsAlive(line) && plain_calls == 3 && plain_length == 3 && memcmp(plain, "ABN", 3) == 0,
               "a queued datagram overtook the current delivery or closed the carrier");
    teardown();
    twfSetCase("compact oversized retained allocation while waiting for a full 16-bit frame");
    setup(IP_PROTO_UDP);
    checkInitialized();
    sbuf_t       *oversized = bufferpoolGetBestFit(env.pool, 4U * 1024U * 1024U + 1, 128);
    const uint8_t partial[] = {255, 255, 'A'};
    memoryCopy(sbufGetMutablePtr(oversized), partial, sizeof(partial));
    sbufSetLength(oversized, sizeof(partial));
    decode(node, line, oversized);
    const buffer_budget_cost_t cost = lineInputCost(line, decode_upstream);
    twfRequire(lineIsAlive(line) && plain_calls == 0 && cost.bytes == sizeof(partial) && cost.charge < (4U << 20) &&
                   ! tunnelInputGated(node, line, decode_upstream),
               "partial frame blocked more input or kept oversized storage");
    uint8_t suffix[65534];
    memset(suffix, 'B', sizeof(suffix));
    decode(node, line, ordinary(suffix, sizeof(suffix)));
    twfRequire(plain_calls == 1 && datagrams[0] == 65535 && plain[0] == 'A' && plain[65534] == 'B',
               "compaction or 16-bit receive boundary changed body");
    teardown();
}

enum
{
    kBatchBytes         = 3 * kUotFramesPerTurn * kUotHeaderSize,
    kFirstDrainDatagram = 2 * kUotFramesPerTurn + 1
};

/* Keep the callback boundary open until EOF so a complete batch still
 * waits in the decoder when Finish revokes its scheduled continuation. */
static void submitBatch(void *context)
{
    uint8_t       wire_bytes[kBatchBytes + kUotHeaderSize] = {0};
    const size_t *length_at_eof                            = context;
    const size_t  length                                   = length_at_eof ? *length_at_eof : kBatchBytes;
    twfRequire(length <= sizeof(wire_bytes), "oversized batch fixture");
    decode(node, line, ordinary(wire_bytes, length));
    twfRequire(plain_calls == kUotFramesPerTurn && tunnelInputGated(node, line, decode_upstream) &&
                   tunnelInputBytes(node, line, decode_upstream) == length - kUotHeaderSize * plain_calls,
               "decoder failed to yield a complete batch at its frame limit");
    if (length_at_eof)
        tunnelCloseFrom(decode_upstream ? prev : next, line);
}

static void testYield(bool eof, size_t extra_bytes)
{
    twfSetCase("yielded empty datagrams drain exactly once before clean or truncated EOF");
    setup(IP_PROTO_TCP);
    size_t     length    = kBatchBytes + extra_bytes;
    const bool truncated = length % kUotHeaderSize != 0;
    wloopInvokeNormalCallback(env.loop, submitBatch, eof ? &length : NULL);
    twfRequire(plain_calls == length / kUotHeaderSize && ! plain_length &&
                   ! lineInputCost(line, decode_upstream).charge,
               "a continuation lost or duplicated a complete empty datagram");
    if (eof)
        twfRequire(! lineIsAlive(line) && line->aborting == truncated && finishes == ! truncated,
                   "EOF bypassed remaining frames or accepted a truncated header");
    else
        twfRequire(lineIsAlive(line) && ! tunnelInputGated(node, line, decode_upstream) && ! finishes,
                   "continuation stopped a live decoder or leaked its gate");
    teardown();
}

static input_result_t abortDuringDrain(tunnel_t *t, line_t *l, input_t *incoming)
{
    inputDrop(incoming);
    if (++plain_calls == kFirstDrainDatagram)
        tunnelFailLine(t, l);
    return kInputReady;
}

static void testAbortDuringDrain(void)
{
    twfSetCase("a receiver aborts on the first datagram of the deferred Finish drain");
    setup(IP_PROTO_TCP);
    // Payload and the initial Finish each emit one batch. Another complete
    // batch remains after the receiver aborts, but no turn may process it.
    if (decode_upstream)
        next->fnPayloadU = abortDuringDrain;
    else
        prev->fnPayloadD = abortDuringDrain;
    size_t length = kBatchBytes + kUotHeaderSize;
    wloopInvokeNormalCallback(env.loop, submitBatch, &length);
    twfRequire(plain_calls == kFirstDrainDatagram && ! finishes && line->aborting && ! lineIsAlive(line) &&
                   ! lineInputCost(line, decode_upstream).charge,
               "Abort delivered another datagram, completed Finish or retained input");
    teardown();
}

// Sixteen 64 KiB wire frames exhaust the byte turn before the frame
// turn. The initial length arrives separately so each handoff fits.
static void submitByteBatch(void *context)
{
    discard       context;
    const uint8_t header[] = {0xff, 0xfe};
    decode(node, line, ordinary(header, sizeof(header)));
    sbuf_t *buf = bufferpoolGetBestFit(env.pool, kTunnelPayloadHandoffBytes, 128);
    for (unsigned i = 0; i < 16; ++i)
    {
        if (i)
            sbufAppendBytesInPlace(buf, header, sizeof(header));
        memorySet(sbufAppendSpaceInPlace(buf, 65534), (int) ('A' + i), 65534);
    }
    sbufAppendBytesInPlace(buf, "\0\0", 2);
    twfRequire(sbufGetLength(buf) == kTunnelPayloadHandoffBytes, "incorrect wire batch length");
    decode(node, line, buf);
    twfRequire(plain_calls == 16 && tunnelInputGated(node, line, decode_upstream) &&
                   tunnelInputBytes(node, line, decode_upstream) == 2,
               "the byte turn overran the next complete datagram");
}

static void testByteYield(void)
{
    twfSetCase("a decoder byte turn can end before the frame count limit");
    setup(IP_PROTO_TCP);
    wloopInvokeNormalCallback(env.loop, submitByteBatch, NULL);
    twfRequire(plain_calls == 17 && plain_length == 16U * 65534 && ! datagrams[16] &&
                   ! lineInputCost(line, decode_upstream).charge && ! tunnelInputGated(node, line, decode_upstream),
               "decoder failed to resume for a waiting empty datagram");
    for (unsigned i = 0; i < 16; ++i)
        twfRequire(datagrams[i] == 65534 && plain[i * 65534] == 'A' + i && plain[(i + 1) * 65534 - 1] == 'A' + i,
                   "byte turn changed a datagram boundary");
    teardown();
}

static void testFailures(void)
{
    twfSetCase("WW retention refusal settles transferred input and both initialized sides");
    setup(IP_PROTO_UDP);
    checkInitialized();
    const uint8_t data[] = {0, 1, 'A'};
    twfRequire(lineTryRebindBudget(prev, line, decode_upstream, NULL, 0), "set empty data allowance");
    decode(node, line, ordinary(data, 1));
    twfRequire(line->aborting && ! lineIsAlive(line) && ! finishes && ! plain_calls &&
                   ! lineInputCost(line, decode_upstream).charge,
               "retention refusal did not abort carrier or release all storage");
    teardown();
    for (unsigned cut = 1; cut < sizeof(data); ++cut)
    {
        twfSetCase("carrier EOF cannot complete a partial datagram");
        setup(IP_PROTO_UDP);
        checkInitialized();
        decode(node, line, ordinary(data, cut));
#ifdef TEST_UOT_SERVER
        tunnelCloseFrom(prev, line);
#else
        tunnelCloseFrom(next, line);
#endif
        twfRequire(! lineIsAlive(line) && line->aborting && ! finishes && ! plain_calls,
                   "partial datagram reached the application or ended successfully");
        teardown();
    }
    twfSetCase("reentrant Init close does not resume parsing or emit payload");
    close_init = true;
    setup(IP_PROTO_TCP);
    twfRequire(! lineIsAlive(line) && wire_calls == 0, "closed Init emitted payload");
    teardown();
    for (unsigned encoder = 0; encoder < 2; ++encoder)
    {
        twfSetCase("reentrant Finish stops dispatch and releases retained private bodies");
        setup(IP_PROTO_UDP);
        checkInitialized();
        close_output = true;
        if (encoder)
            encode(node, line, input("payload", 7, WW_HAVE_SPLICE, 0));
        else
        {
            const uint8_t framed[] = {0, 0, 0, 1, 'B'};
            decode(node, line, input(framed, sizeof(framed), WW_HAVE_SPLICE, 0));
            twfRequire(plain_calls == 1 && datagrams[0] == 0, "Finish from an empty datagram missed its boundary");
        }
        twfRequire(! lineIsAlive(line) && wire_calls + plain_calls == 1, "closed output continued dispatch");
        teardown();
    }
}

static void testStartup(void)
{
    twfSetCase("incompatible transport rejected before forwarding Init");
    setup(IP_PROTO_UDP);
    line_t *incompatible = twfObservedLine(prev);
#ifdef TEST_UOT_SERVER
    const uint8_t wrong = kAddressContextTransportUdp;
#else
    const uint8_t wrong = kAddressContextTransportTcp;
#endif
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(incompatible), wrong);
    tunnelNextUpstreamInit(prev, incompatible);
    twfRequire(inits == 1 && finishes == 1 && ! lineIsAlive(incompatible),
               "incompatible transport reached next or retained a participant");
    twfReleaseObservedLine(incompatible);
    teardown();

    twfSetCase("admission and short prefix space before transport Est");
    withhold_est = true;
    setup(IP_PROTO_UDP);
    sbuf_t *buf = ordinary("x", 1);
    buf->data   = buf->head;
    sbufWrite(buf, "x", 1);
    encode(node, line, buf);
    twfRequire(wire_calls == 1 && wire_length == 3 && memcmp(wire, "\0\1x", 3) == 0,
               "short headroom or missing Est stopped an admitted datagram");
    decode(node, line, ordinary(wire, 3));
    twfRequire(plain_calls == 1 && datagrams[0] == 1 && plain[0] == 'x', "decoder waited for Est");
    teardown();

    twfSetCase("Init Est reentry frames early datagrams without control output");
    startup_payload = true;
    setup(IP_PROTO_TCP);
    twfRequire(inits == 1 && wire_calls == 1 && wire_length == 7 && wire[0] == 0 && wire[1] == 5 &&
                   memcmp(wire + 2, "early", 5) == 0,
               "startup lost or prefixed early datagram with control bytes");
    teardown();
    twfSetCase("Pause and Resume relay immediately after Init without control output");
    startup_pause = true;
    setup(IP_PROTO_TCP);
    checkInitialized();
    twfRequire(tunnelConsumerPaused(prev, line, true), "Init-time Pause did not reach previous node");
    tunnelReleaseInput(next, line, true);
    tunnelHoldPressure(prev, line, false);
    tunnelReleaseInput(prev, line, false);
    twfRequire(! tunnelConsumerPaused(prev, line, true) && ! tunnelConsumerPaused(next, line, false) && wire_calls == 0,
               "Pause/Resume lost forwarding or emitted bytes");
    teardown();
    twfSetCase("encoder reentry follows the complete older datagram");
    setup(IP_PROTO_UDP);
    checkInitialized();
    inject_encode = true;
    encode(node, line, input("A", 1, WW_HAVE_SPLICE, 0));
    twfRequire(wire_calls == 2, "encoder lost reentrant datagram");
    expectEncoded((const uint8_t *) "Anested", 7);
    teardown();
}

#if WW_HAVE_SPLICE
static void testOversizedPipe(void)
{
    twfSetCase("oversized private-pipe datagram is dropped intact and recycled");
    setup(IP_PROTO_TCP);
    checkInitialized();
    uint8_t data[65376 + 4096];
    memset(data, 'A', sizeof(data));
    sbuf_t *buf = pipeBytes(data, sizeof(data), 65376);
    encode(node, line, buf);
    twfRequire(lineIsAlive(line) && wire_calls == 0, "oversized datagram was split or closed the line");
    teardown();
}

static void testDecodeFallback(void)
{
    twfSetCase("pipe inventory exhaustion materializes complete frame with correct boundaries");
    setup(IP_PROTO_UDP);
    checkInitialized();
    const uint8_t                data[] = {0, 3, 'a', 'b', 'c', 0, 1, 'd'};
    sbuf_t                      *buf    = pipeBytes(data, sizeof(data), 0);
    test_splice_inventory_hold_t held   = testSpliceInventoryHoldAvailable(getCurrentWorkerBufferPool());
    decode(node, line, buf);
    testSpliceInventoryReleaseHeld(&held);
    twfRequire(plain_calls == 2 && datagrams[0] == 3 && datagrams[1] == 1 && plain_length == 4 &&
                   memcmp(plain, "abcd", 4) == 0,
               "fallback changed datagram boundaries or bytes");
    teardown();
}
#endif

#include "input_cursor_cases.h"

int main(void)
{
    testInputCursor();
    const uint8_t source_protocols[] = {IP_PROTO_UDP, IP_PROTO_TCP, 0};
    for (unsigned i = 0; i < sizeof(source_protocols); ++i)
    {
        testOpaqueEncode(source_protocols[i], false, 0);
#if WW_HAVE_SPLICE
        testOpaqueEncode(source_protocols[i], WW_HAVE_SPLICE, 3);
#endif
        testDecode(source_protocols[i], false, 0, false);
#if WW_HAVE_SPLICE
        testDecode(source_protocols[i], WW_HAVE_SPLICE, 0, false);
        testDecode(source_protocols[i], WW_HAVE_SPLICE, 2, false);
#endif
        testDecode(source_protocols[i], WW_HAVE_SPLICE, 0, true);
    }
    testReentrantDecode();
    testLargeDecode();
    testEmptyDatagrams(false);
#if WW_HAVE_SPLICE
    testEmptyDatagrams(true);
#endif
    testAdmission();
    testDeferredRanges();
    testYield(false, 0);
    testYield(true, 0);
    testYield(true, 1);
    testYield(true, kUotHeaderSize);
    testAbortDuringDrain();
    testByteYield();
    testFailures();
    testStartup();
#if WW_HAVE_SPLICE
    testOversizedPipe();
    testDecodeFallback();
#endif
    return 0;
}
