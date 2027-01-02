/*
 * Covers: udp over tcp large payload; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Setup: Real runtime/component code with the explicit worker/line/neighbour fixture and any linker
 * seams shown below. Line and buffer settlement remains the scenario owner's responsibility.
 * Cases: testPayload
 * Checks: One length-prefixed callback per accepted datagram, exact content and length, oversized input
 * dropped intact, bounded queued storage, and UDP destination setup independent of source protocol metadata.
 * Limits: Platform/feature branches remain conditional. Component fixtures do not establish host-network
 * or application-throughput behavior.
 * CTest: waterwall.udpovertcpclient_large_payload_unit; waterwall.udpovertcpserver_large_payload_unit
 */
/* Source protocol metadata never changes datagram framing or size limits. */
#ifdef TEST_UOT_SERVER
#include "UdpOverTcpServer/interface.h"
#include "UdpOverTcpServer/structure.h"
#define nodeGet        nodeUdpOverTcpServerGet
#define encodeDatagram tunnelDownstreamPayload
#else
#include "UdpOverTcpClient/interface.h"
#include "UdpOverTcpClient/structure.h"
#define nodeGet        nodeUdpOverTcpClientGet
#define encodeDatagram tunnelUpstreamPayload
#endif
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "loggers/network_logger.h"

static uint32_t expected_length;
static uint32_t payload_calls;
static char     captured_log[2048];
static unsigned drop_reports;

static void captureDrop(int level, const char *message, int length)
{
    discard level;
    if (strstr(message, "unsupported payload size") != NULL)
    {
        ++drop_reports;
        snprintf(captured_log, sizeof(captured_log), "%.*s", length, message);
    }
}

static uint8_t payloadByte(uint32_t index)
{
    return (uint8_t) (index * 17U + 9U);
}

static input_result_t encodedSink(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++payload_calls;
    twfRequire(tunnelStreamBufferFits(buf), "UOT frame exceeded the stream handoff limits");
    const uint8_t *wire = sbufGetRawPtr(buf);
    twfRequire(sbufGetLength(buf) == expected_length + kUotHeaderSize, "UOT changed the total payload length");
    uint16_t network_length;
    memoryCopy(&network_length, wire, kUotHeaderSize);
    twfRequire(ntohs(network_length) == expected_length, "UOT changed the datagram length");
    for (uint32_t i = 0; i < expected_length; ++i)
        twfRequire(wire[kUotHeaderSize + i] == payloadByte(i), "UOT changed datagram content");
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void testPayload(uint8_t source_protocol, uint32_t length, bool held)
{
    twfSetCase(
        held ? "UOT compacts oversized storage before queueing a single frame"
             : "UOT frames one UDP datagram per callback and drops oversized input regardless of source metadata");
    twf_worker_env_t env;
    twfWorkerEnvSetup(&env, LARGE_BUFFER_SIZE_RAM_HIGH, 32);
    twf_trace_t trace = {0};
    tunnel_t   *prev  = twfCreatePrevTunnel(&trace);
    node_t      descriptor = nodeGet();
    tunnel_t   *uot        = descriptor.createHandle(&descriptor);
    tunnel_t   *next  = twfCreateNextTunnel(&trace);
    twfRequire(uot != NULL, "could not create UOT");
    tunnelBind(prev, uot);
    tunnelBind(uot, next);
    tunnel_t       *path[] = {prev, uot, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), false);
    line_t         *line   = twfObservedLine(prev);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(line), source_protocol);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportBoth);
    tunnelNextUpstreamInit(prev, line);
#ifdef TEST_UOT_SERVER
    twfRequire(lineGetDestinationAddressContext(line)->proto_udp && ! lineGetDestinationAddressContext(line)->proto_tcp,
               "UOT server did not initialize UDP destination");
    prev->fnPayloadD = encodedSink;
    const bool upstream = false;
#else
    twfRequire(lineGetDestinationAddressContext(line)->proto_tcp && ! lineGetDestinationAddressContext(line)->proto_udp,
               "UOT client did not initialize TCP destination");
    next->fnPayloadU = encodedSink;
    const bool upstream = true;
#endif
    tunnel_t *receiver = upstream ? next : prev;
    sbuf_t   *input;
    if (held)
    {
        const size_t limit = kTunnelStreamHandoffCharge + tunnelQueuedEventSize();
        twfRequire(lineTryRebindBudget(uot, line, upstream, NULL, limit), "could not limit UOT receiver storage");
        tunnelHoldInput(receiver, line, upstream);
        input = twfTrackAcquired(sbufCreateWithPadding(kTunnelStreamHandoffCharge, 32));
        twfRequire(sbufGetQueueCharge(input) > kTunnelStreamHandoffCharge, "expected oversized UOT storage");
    }
    else
        input = bufferpoolGetLargeBuffer(env.pool);
    uint8_t *raw = sbufGetMutablePtr(input);
    for (uint32_t i = 0; i < length; ++i)
        raw[i] = payloadByte(i);
    sbufSetLength(input, length);
    expected_length = length;
    payload_calls   = 0;
    captured_log[0] = '\0';
    drop_reports    = 0;
    encodeDatagram(uot, line, input);
    if (held)
    {
        twfRequire(lineIsAlive(line) && ! payload_calls && linePayloadParked(line, upstream) &&
                       lineQueuedPayloadCount(line, upstream) == 1,
                   "UOT failed to queue one frame at the held receiver");
        tunnelReleaseInput(receiver, line, upstream);
        twfRequire(lineIsAlive(line) && ! lineInputCost(line, upstream).charge,
                   "UOT left a charged frame after replay");
    }
    const bool accepted = length <= kMaxAllowedUDPPacketLength;
    twfRequire(payload_calls == (accepted ? 1U : 0U),
               "UOT emitted multiple callbacks or accepted an oversized datagram");
    if (! accepted)
    {
        char observed[64], limit[64];
        snprintf(observed, sizeof(observed), "last_payload_bytes=%u", length);
        snprintf(limit, sizeof(limit), "max_payload_bytes=%u", (unsigned) kMaxAllowedUDPPacketLength);
        twfRequire(drop_reports == 1 && strstr(captured_log, "dropping datagrams") != NULL &&
                       strstr(captured_log, observed) != NULL && strstr(captured_log, limit) != NULL &&
                       strstr(captured_log, "drops=1") != NULL,
                   "UOT oversized drop diagnostic omitted action, observed bytes, limit, or count");
        /* A second event is aggregated and must be reported by line cleanup. */
        sbuf_t *second = bufferpoolGetLargeBuffer(env.pool);
        sbufSetLength(second, length);
        encodeDatagram(uot, line, second);
        twfRequire(drop_reports == 1, "UOT repeated datagram rejection flooded diagnostics");
    }
    tunnelCloseFrom(prev, line);
    twfRequire(accepted ? drop_reports == 0 : drop_reports == 2 && strstr(captured_log, "total_drops=2") != NULL,
               "UOT final drop summary lost pending rejections or logged accepted data");
    twfReleaseObservedLine(line);
    twfChainDestroy(chain);
    tunnelDestroy(uot);
    memoryFree(descriptor.type);
    tunnelDestroy(prev);
    tunnelDestroy(next);
    twfRequireNoLeakedBuffers();
    twfWorkerEnvTeardown(&env);
}

int main(void)
{
    twfRequire(createNetworkLogger(NULL, false) != NULL, "UOT logger setup failed");
    loggerSetLevel(getNetworkLogger(), LOG_LEVEL_WARN);
    loggerSetHandler(getNetworkLogger(), captureDrop);
    const uint8_t source_protocols[] = {IP_PROTO_UDP, IP_PROTO_TCP, 0};
    for (unsigned i = 0; i < sizeof(source_protocols); ++i)
    {
        testPayload(source_protocols[i], 0, false);
        testPayload(source_protocols[i], 1, false);
        testPayload(source_protocols[i], kMaxAllowedUDPPacketLength, false);
        testPayload(source_protocols[i], kMaxAllowedUDPPacketLength + 1, false);
        testPayload(source_protocols[i], LARGE_BUFFER_SIZE_RAM_HIGH, false);
    }
    testPayload(IP_PROTO_UDP, 1, true);
    testPayload(IP_PROTO_UDP, 0, true);
    networkloggerDestroy();
    return 0;
}
