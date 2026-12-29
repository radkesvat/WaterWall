#include "structure.h"
#include "tunnel_progress.h"

#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"

// Kept in its own block below the logger: device_flow_affinity.h pulls in the
// internal logger, and whichever logger a translation unit sees first is the
// one every LOGx in it reports to.

static const uint32_t kTesterClientChunkSizes[kTesterClientChunkCount] = {
    1U,
    2U,
    4U,
    32U,
    512U,
    1024U,
    4096U,
    32768U,
    32769U,
    1 * 1024U * 1024U,
    2 * 1024U * 1024U,
};

static const uint32_t kTesterClientPacketChunkSizes[kTesterClientChunkCount] = {
    1U,
    2U,
    4U,
    32U,
    64U,
    128U,
    256U,
    512U,
    1024U,
    kMaxAllowedPacketLength - 1U,
    kMaxAllowedPacketLength,
};

static const uint32_t kTesterClientPacketIpv4ChunkSizes[kTesterClientChunkCount] = {
    21U,
    22U,
    24U,
    52U,
    84U,
    148U,
    276U,
    532U,
    1044U,
    kMaxAllowedPacketLength - 1U,
    kMaxAllowedPacketLength,
};

static const uint32_t kTesterClientPacketIpv4TransportChunkSizes[kTesterClientChunkCount] = {
    41U,
    42U,
    44U,
    52U,
    84U,
    148U,
    276U,
    532U,
    1044U,
    kMaxAllowedPacketLength - 1U,
    kMaxAllowedPacketLength,
};

enum
{
    kTesterClientPacketIpv4RequestSourcePort = 40123,
    kTesterClientPacketIpv4RequestDestPort   = 40234,
    // Minimal IPv4 header plus the two transport ports: everything the shared
    // flow-affinity hash reads for a port-carrying transport.
    kTesterClientPacketIpv4AffinityProbeSize = 24,
    kTesterClientPacketIpv4AffinityPortScan  = 4096
};

static inline uint16_t testerclientPacketIpv4HeaderLength(void)
{
    return (uint16_t) sizeof(struct ip_hdr);
}

static uint16_t testerclientPacketIpv4TransportHeaderLength(const testerclient_tstate_t *ts)
{
    switch (ts->packet_ipv4_transport)
    {
    case kTesterClientPacketIpv4TransportTcp:
        return (uint16_t) sizeof(struct tcp_hdr);
    case kTesterClientPacketIpv4TransportUdp:
        return (uint16_t) sizeof(struct udp_hdr);
    case kTesterClientPacketIpv4TransportIcmp:
        return (uint16_t) sizeof(struct icmp_echo_hdr);
    default:
        return 0;
    }
}

static uint16_t testerclientPacketIpv4PayloadOffset(const testerclient_tstate_t *ts)
{
    return testerclientPacketIpv4HeaderLength() + testerclientPacketIpv4TransportHeaderLength(ts);
}

static inline const uint32_t *testerclientGetChunkTable(tunnel_t *t)
{
    testerclient_tstate_t *ts = tunnelGetState(t);

    if (! ts->packet_mode)
    {
        return kTesterClientChunkSizes;
    }

    if (ts->packet_ipv4_mode && ts->packet_ipv4_transport != kTesterClientPacketIpv4TransportNone)
    {
        return kTesterClientPacketIpv4TransportChunkSizes;
    }

    return ts->packet_ipv4_mode ? kTesterClientPacketIpv4ChunkSizes : kTesterClientPacketChunkSizes;
}

static uint8_t testerclientFlowMarker(uint8_t flow_id, testerclient_direction_e direction)
{
    return (uint8_t) (flow_id ^ ((direction == kTesterClientDirectionResponse) ? 0xC3U : 0x3CU));
}

static uint8_t testerclientPatternByte(uint32_t offset, uint8_t chunk_index, uint8_t flow_id,
                                       testerclient_direction_e direction)
{
    // The very first byte carries the client-selected flow id so the far end can
    // derive the deterministic pattern even if adapters remap the connection to a
    // different worker.
    if (chunk_index == 0 && offset == 0)
    {
        return testerclientFlowMarker(flow_id, direction);
    }

    uint32_t value = offset;
    value ^= value >> 13;
    value *= 0x45d9f3bu;
    value ^= ((uint32_t) chunk_index + 1U) * 0x27d4eb2du;
    value ^= ((uint32_t) flow_id + 1U) * 0x165667b1u;
    value ^= (direction == kTesterClientDirectionResponse) ? 0xA5A5A5A5u : 0x5A5A5A5Au;
    value ^= value >> 16;
    return (uint8_t) value;
}

static uint8_t testerclientGetFlowId(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls = lineGetState(l, t);

    return ls->flow_id;
}

static void testerclientFillBytesForFlow(uint8_t flow_id, uint8_t *ptr, uint32_t payload_len, uint8_t chunk_index,
                                         uint32_t chunk_offset, testerclient_direction_e direction)
{
    for (uint32_t i = 0; i < payload_len; ++i)
    {
        ptr[i] = testerclientPatternByte(chunk_offset + i, chunk_index, flow_id, direction);
    }
}

static void testerclientFillPayloadForFlow(uint8_t flow_id, sbuf_t *buf, uint8_t chunk_index, uint32_t chunk_offset,
                                           testerclient_direction_e direction)
{
    uint32_t payload_len = sbufGetLength(buf);
    uint8_t *ptr         = sbufGetMutablePtr(buf);

    testerclientFillBytesForFlow(flow_id, ptr, payload_len, chunk_index, chunk_offset, direction);
}

static void testerclientPacketIpv4DirectionAddrs(const testerclient_tstate_t *ts, testerclient_direction_e direction,
                                                 uint32_t *src_addr, uint32_t *dest_addr)
{
    if (direction == kTesterClientDirectionRequest)
    {
        *src_addr  = ts->packet_ipv4_source_addr;
        *dest_addr = ts->packet_ipv4_dest_addr;
        return;
    }

    *src_addr  = ts->packet_ipv4_dest_addr;
    *dest_addr = ts->packet_ipv4_source_addr;
}

/*
 * Optional worker-affine request flow.
 *
 * The default synthetic flow is byte-identical on every worker, so a chain that
 * restores inner-flow worker affinity funnels all of them onto one worker and the
 * per-worker request/response state machines stop lining up. With
 * packet-ipv4->worker-affine-flow enabled, each worker instead uses the first
 * request source port whose flow selects that same worker. The flow hash is
 * symmetric, so the response direction resolves to the same worker, and both
 * testers derive the port identically from settings they already share.
 *
 * Every caller runs on the line's own event worker, which for a packet line is
 * the worker whose flow this is.
 */
static uint16_t testerclientPacketIpv4WorkerSourcePort(const testerclient_tstate_t *ts)
{
    if (! ts->packet_ipv4_worker_affine_flow)
    {
        return (uint16_t) kTesterClientPacketIpv4RequestSourcePort;
    }

    const wid_t wid = getCurrentWorkerWID();
    uint8_t     probe[kTesterClientPacketIpv4AffinityProbeSize];

    memoryZero(probe, sizeof(probe));
    probe[0] = 0x45;
    probe[9] = ts->packet_ipv4_protocol;
    // The hash only trusts bytes inside the declared total length, so the probe
    // has to declare its own size or its ports are not read at all.
    PUT_BE16(probe + 2, (uint16_t) kTesterClientPacketIpv4AffinityProbeSize);
    memoryCopy(probe + 12, &ts->packet_ipv4_source_addr, sizeof(ts->packet_ipv4_source_addr));
    memoryCopy(probe + 16, &ts->packet_ipv4_dest_addr, sizeof(ts->packet_ipv4_dest_addr));
    PUT_BE16(probe + 22, (uint16_t) kTesterClientPacketIpv4RequestDestPort);

    for (uint32_t offset = 0; offset < kTesterClientPacketIpv4AffinityPortScan; ++offset)
    {
        const uint16_t candidate = (uint16_t) (kTesterClientPacketIpv4RequestSourcePort + offset);
        wid_t          selected  = 0;

        if (candidate == (uint16_t) kTesterClientPacketIpv4RequestDestPort)
        {
            continue;
        }

        PUT_BE16(probe + 20, candidate);

        if (deviceFlowAffineWID(probe, sizeof(probe), &selected) && selected == wid)
        {
            return candidate;
        }
    }

    LOGF("TesterClient: no request source port in the scan window maps to worker %u", (unsigned int) wid);
    abortProgramNow(1);
}

static void testerclientPacketIpv4DirectionPorts(const testerclient_tstate_t *ts, testerclient_direction_e direction,
                                                 uint16_t *src_port, uint16_t *dest_port)
{
    const uint16_t request_source_port = testerclientPacketIpv4WorkerSourcePort(ts);

    if (direction == kTesterClientDirectionRequest)
    {
        *src_port  = request_source_port;
        *dest_port = (uint16_t) kTesterClientPacketIpv4RequestDestPort;
        return;
    }

    *src_port  = (uint16_t) kTesterClientPacketIpv4RequestDestPort;
    *dest_port = request_source_port;
}

static void testerclientWritePacketIpv4Header(testerclient_tstate_t *ts, sbuf_t *buf,
                                              testerclient_direction_e direction)
{
    uint8_t       *packet     = sbufGetMutablePtr(buf);
    struct ip_hdr *ipheader   = (struct ip_hdr *) packet;
    uint32_t       src_addr   = 0;
    uint32_t       dest_addr  = 0;
    uint16_t       packet_len = (uint16_t) sbufGetLength(buf);
    uint16_t       header_len = testerclientPacketIpv4HeaderLength();
    uint16_t       packet_id  = (uint16_t) (atomicAdd(&ts->packet_ipv4_identification, 1U) + 1U);

    testerclientPacketIpv4DirectionAddrs(ts, direction, &src_addr, &dest_addr);

    memoryZero(packet, header_len);

    IPH_VHL_SET(ipheader, 4, header_len / 4U);
    IPH_TOS_SET(ipheader, 0);
    IPH_LEN_SET(ipheader, lwip_htons(packet_len));
    IPH_ID_SET(ipheader, lwip_htons(packet_id));
    IPH_OFFSET_SET(ipheader, 0);
    IPH_TTL_SET(ipheader, ts->packet_ipv4_ttl);
    IPH_PROTO_SET(ipheader, ts->packet_ipv4_protocol);
    IPH_CHKSUM_SET(ipheader, 0);
    ipheader->src.addr  = src_addr;
    ipheader->dest.addr = dest_addr;
}

static void testerclientWritePacketIpv4Transport(testerclient_tstate_t *ts, sbuf_t *buf, uint8_t chunk_index,
                                                 testerclient_direction_e direction)
{
    uint8_t *packet        = sbufGetMutablePtr(buf);
    uint8_t *transport     = packet + testerclientPacketIpv4HeaderLength();
    uint16_t transport_len = (uint16_t) (sbufGetLength(buf) - testerclientPacketIpv4HeaderLength());
    uint16_t src_port      = 0;
    uint16_t dest_port     = 0;

    testerclientPacketIpv4DirectionPorts(ts, direction, &src_port, &dest_port);

    switch (ts->packet_ipv4_transport)
    {
    case kTesterClientPacketIpv4TransportTcp: {
        struct tcp_hdr *tcpheader = (struct tcp_hdr *) transport;

        memoryZero(tcpheader, sizeof(*tcpheader));
        tcpheader->src   = lwip_htons(src_port);
        tcpheader->dest  = lwip_htons(dest_port);
        tcpheader->seqno = lwip_htonl(0x10203040U + (uint32_t) chunk_index);
        tcpheader->ackno = lwip_htonl(0x50607080U + (uint32_t) chunk_index);
        TCPH_HDRLEN_FLAGS_SET(tcpheader, sizeof(*tcpheader) / 4U, TCP_ACK | TCP_PSH);
        tcpheader->wnd  = lwip_htons(64240U);
        tcpheader->urgp = 0;
        return;
    }
    case kTesterClientPacketIpv4TransportUdp: {
        struct udp_hdr *udpheader = (struct udp_hdr *) transport;

        memoryZero(udpheader, sizeof(*udpheader));
        udpheader->src  = lwip_htons(src_port);
        udpheader->dest = lwip_htons(dest_port);
        udpheader->len  = lwip_htons(transport_len);
        return;
    }
    case kTesterClientPacketIpv4TransportIcmp: {
        struct icmp_echo_hdr *icmpheader = (struct icmp_echo_hdr *) transport;

        memoryZero(icmpheader, sizeof(*icmpheader));
        ICMPH_TYPE_SET(icmpheader, direction == kTesterClientDirectionRequest ? ICMP_ECHO : ICMP_ER);
        ICMPH_CODE_SET(icmpheader, 0);
        icmpheader->id    = lwip_htons(0x5151U);
        icmpheader->seqno = lwip_htons(chunk_index);
        return;
    }
    default:
        return;
    }
}

static bool testerclientVerifyPacketIpv4Transport(testerclient_tstate_t *ts, sbuf_t *buf, uint8_t chunk_index,
                                                  testerclient_direction_e direction)
{
    uint8_t       *packet             = sbufGetMutablePtr(buf);
    struct ip_hdr *ipheader           = (struct ip_hdr *) packet;
    uint8_t       *transport          = packet + testerclientPacketIpv4HeaderLength();
    uint16_t       transport_len      = (uint16_t) (sbufGetLength(buf) - testerclientPacketIpv4HeaderLength());
    uint16_t       src_port           = 0;
    uint16_t       dest_port          = 0;
    uint16_t       transport_checksum = 0;

    if (ts->packet_ipv4_transport == kTesterClientPacketIpv4TransportNone)
    {
        return true;
    }

    testerclientPacketIpv4DirectionPorts(ts, direction, &src_port, &dest_port);

    switch (ts->packet_ipv4_transport)
    {
    case kTesterClientPacketIpv4TransportTcp: {
        struct tcp_hdr *tcpheader = (struct tcp_hdr *) transport;

        if (transport_len < sizeof(*tcpheader) || tcpheader->src != lwip_htons(src_port) ||
            tcpheader->dest != lwip_htons(dest_port) || TCPH_HDRLEN_BYTES(tcpheader) != sizeof(*tcpheader) ||
            TCPH_FLAGS(tcpheader) != (TCP_ACK | TCP_PSH) ||
            tcpheader->seqno != lwip_htonl(0x10203040U + (uint32_t) chunk_index) ||
            tcpheader->ackno != lwip_htonl(0x50607080U + (uint32_t) chunk_index) ||
            tcpheader->wnd != lwip_htons(64240U) || tcpheader->urgp != 0)
        {
            return false;
        }
        transport_checksum = tcpheader->chksum;
        break;
    }
    case kTesterClientPacketIpv4TransportUdp: {
        struct udp_hdr *udpheader = (struct udp_hdr *) transport;

        if (transport_len < sizeof(*udpheader) || udpheader->src != lwip_htons(src_port) ||
            udpheader->dest != lwip_htons(dest_port) || udpheader->len != lwip_htons(transport_len))
        {
            return false;
        }
        transport_checksum = udpheader->chksum;
        break;
    }
    case kTesterClientPacketIpv4TransportIcmp: {
        struct icmp_echo_hdr *icmpheader    = (struct icmp_echo_hdr *) transport;
        uint8_t               expected_type = direction == kTesterClientDirectionRequest ? ICMP_ECHO : ICMP_ER;

        if (transport_len < sizeof(*icmpheader) || icmpheader->type != expected_type || icmpheader->code != 0 ||
            icmpheader->id != lwip_htons(0x5151U) || icmpheader->seqno != lwip_htons(chunk_index))
        {
            return false;
        }
        transport_checksum = icmpheader->chksum;
        break;
    }
    default:
        return false;
    }

    uint16_t ip_checksum = IPH_CHKSUM(ipheader);
    calcFullPacketChecksum(packet, sbufGetLength(buf));

    const bool ip_checksum_matches = IPH_CHKSUM(ipheader) == ip_checksum;
    IPH_CHKSUM_SET(ipheader, ip_checksum);

    // Verification must preserve the received bytes even when either checksum is invalid.
    uint16_t computed_transport_checksum;
    switch (ts->packet_ipv4_transport)
    {
    case kTesterClientPacketIpv4TransportTcp:
        computed_transport_checksum            = ((struct tcp_hdr *) transport)->chksum;
        ((struct tcp_hdr *) transport)->chksum = transport_checksum;
        break;
    case kTesterClientPacketIpv4TransportUdp:
        computed_transport_checksum            = ((struct udp_hdr *) transport)->chksum;
        ((struct udp_hdr *) transport)->chksum = transport_checksum;
        break;
    case kTesterClientPacketIpv4TransportIcmp:
        computed_transport_checksum                  = ((struct icmp_echo_hdr *) transport)->chksum;
        ((struct icmp_echo_hdr *) transport)->chksum = transport_checksum;
        break;
    default:
        return false;
    }

    return ip_checksum_matches && computed_transport_checksum == transport_checksum;
}

static bool testerclientDecodePacketIpv4(tunnel_t *t, sbuf_t *buf, testerclient_direction_e direction,
                                         uint8_t chunk_index, uint8_t **payload_ptr, uint32_t *payload_len)
{
    testerclient_tstate_t *ts             = tunnelGetState(t);
    const uint32_t         packet_len     = sbufGetLength(buf);
    const uint16_t         header_len     = testerclientPacketIpv4HeaderLength();
    const uint16_t         payload_offset = testerclientPacketIpv4PayloadOffset(ts);

    if (packet_len < payload_offset)
    {
        return false;
    }

    const struct ip_hdr *ipheader = (const struct ip_hdr *) sbufGetRawPtr(buf);
    if ((IPH_V(ipheader) != 4) || (IPH_HL_BYTES(ipheader) != header_len))
    {
        return false;
    }

    if ((lwip_ntohs(IPH_OFFSET(ipheader)) != 0) || (IPH_PROTO(ipheader) != ts->packet_ipv4_protocol))
    {
        return false;
    }

    if (lwip_ntohs(IPH_LEN(ipheader)) != packet_len)
    {
        return false;
    }

    uint32_t expected_src  = 0;
    uint32_t expected_dest = 0;
    testerclientPacketIpv4DirectionAddrs(ts, direction, &expected_src, &expected_dest);

    if ((ipheader->src.addr != expected_src) || (ipheader->dest.addr != expected_dest))
    {
        return false;
    }

    if (! testerclientVerifyPacketIpv4Transport(ts, buf, chunk_index, direction))
    {
        return false;
    }

    *payload_ptr = sbufGetMutablePtr(buf) + payload_offset;
    *payload_len = packet_len - payload_offset;
    return true;
}

static void testerclientReportFailure(line_t *l, const char *reason)
{
    LOGE("TesterClient: worker %u failed: %s", (unsigned int) lineGetWID(l), reason);
    if (! requestProgramShutdown(1))
    {
        LOGF("TesterClient: worker %u failed: %s; orderly shutdown unavailable", (unsigned int) lineGetWID(l), reason);
        abortProgramNow(1);
    }
}

/* The received Finish path already owns retirement. */
void testerclientFail(tunnel_t *t, line_t *l, const char *reason)
{
    testerclient_lstate_t *ls = lineGetState(l, t);
    ls->terminal_failure      = true;
    testerclientReportFailure(l, reason);
    if (! l->is_packet_line && lineCanStartWork(l, t))
        tunnelCloseFrom(t, l);
}

static void testerclientCloseVerified(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls = lineGetState(l, t);
    ls->close_verified        = true;
    tunnelCloseFrom(t, l);
}

uint8_t testerclientGetChunkCount(tunnel_t *t)
{
    testerclient_tstate_t *ts = tunnelGetState(t);

    assert(ts->chunk_count > 0);
    assert(ts->chunk_count <= kTesterClientChunkCount);
    return ts->chunk_count;
}

uint32_t testerclientGetChunkSize(tunnel_t *t, uint8_t index)
{
    testerclient_tstate_t *ts = tunnelGetState(t);
    uint32_t               chunk_size;

    assert(index < testerclientGetChunkCount(t));
    chunk_size = testerclientGetChunkTable(t)[index];

    if (ts->packet_mode && ts->max_payload_size > 0 && chunk_size > ts->max_payload_size)
    {
        chunk_size = ts->max_payload_size;
    }

    return chunk_size;
}

uint64_t testerclientGetRemainingBytes(tunnel_t *t, uint8_t index)
{
    uint64_t        remaining   = 0;
    const uint32_t *chunk_sizes = testerclientGetChunkTable(t);

    const uint8_t chunk_count = testerclientGetChunkCount(t);

    for (uint8_t i = index; i < chunk_count; ++i)
    {
        remaining += chunk_sizes[i];
    }

    return remaining;
}

/*
 * Category D (invariant): every failure below means the generator was asked for
 * a payload that its own validated configuration and scheduling can never
 * produce, so none of them is a peer-selectable runtime verdict. They hard-abort
 * rather than request an orderly shutdown, which makes this function
 * non-nullable: callers may use the returned buffer without a NULL check.
 */
sbuf_t *testerclientCreatePayload(tunnel_t *t, line_t *l, uint8_t chunk_index, uint32_t chunk_offset,
                                  uint32_t payload_len, testerclient_direction_e direction)
{
    buffer_pool_t         *pool = lineGetBufferPool(l);
    testerclient_tstate_t *ts   = tunnelGetState(t);
    sbuf_t                *buf  = NULL;

    if (ts->packet_mode)
    {
        if (payload_len != testerclientGetChunkSize(t, chunk_index))
        {
            LOGF("TesterClient: packet-mode payload generation attempted to split a packet chunk");
            abortProgramNow(1);
        }

        if (bufferpoolGetSmallBufferSize(pool) < kMaxAllowedPacketLength)
        {
            LOGF("TesterClient: packet-mode requires enough small-buffer capacity for the maximum packet length");
            abortProgramNow(1);
        }

        buf = bufferpoolGetSmallBuffer(pool);
    }
    else if (payload_len <= bufferpoolGetSmallBufferSize(pool))
    {
        buf = bufferpoolGetSmallBuffer(pool);
    }
    else if (payload_len <= bufferpoolGetLargeBufferSize(pool))
    {
        buf = bufferpoolGetLargeBuffer(pool);
    }
    else
    {
        LOGF("TesterClient: stream-mode payload generation exceeded large buffer size");
        abortProgramNow(1);
    }

    sbufSetLength(buf, payload_len);

    if (ts->packet_mode && ts->packet_ipv4_mode)
    {
        const uint16_t payload_offset = testerclientPacketIpv4PayloadOffset(ts);

        if (payload_len <= payload_offset)
        {
            LOGF("TesterClient: packet-ipv4 chunk size is smaller than the configured packet headers");
            abortProgramNow(1);
        }

        testerclientWritePacketIpv4Header(ts, buf, direction);
        testerclientWritePacketIpv4Transport(ts, buf, chunk_index, direction);
        testerclientFillBytesForFlow(testerclientGetFlowId(t, l),
                                     sbufGetMutablePtr(buf) + payload_offset,
                                     payload_len - payload_offset,
                                     chunk_index,
                                     chunk_offset,
                                     direction);
        calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf));
        return buf;
    }

    testerclientFillPayloadForFlow(testerclientGetFlowId(t, l), buf, chunk_index, chunk_offset, direction);

    return buf;
}

/* A normal test sequence can cross TCP deliveries or several UDP
 * datagrams. Verify the complete item once, retaining only an offset
 * into the deterministic pattern for the next arrival. */
bool testerclientVerifyStreamInput(tunnel_t *t, line_t *l, const sbuf_t *buf)
{
    testerclient_lstate_t *ls        = lineGetState(l, t);
    const uint8_t         *bytes     = sbufGetRawPtr(buf);
    size_t                 available = sbufGetLength(buf);
    assert(! sbufIsSplice(buf));
    while (available != 0)
    {
        const uint8_t  index = ls->response_rx_index;
        const uint32_t size  = testerclientGetChunkSize(t, index);
        const uint32_t count = (uint32_t) min(available, (size_t) (size - ls->response_rx_offset));
        for (uint32_t i = 0; i < count; ++i)
        {
            const uint32_t offset = ls->response_rx_offset + i;
            const uint8_t  expected =
                testerclientPatternByte(offset, index, ls->flow_id, kTesterClientDirectionResponse);
            if (bytes[i] != expected)
            {
                LOGE("TesterClient: worker %u response chunk %u mismatch at byte %u (expected=0x%02x actual=0x%02x)",
                     (unsigned) lineGetWID(l),
                     (unsigned) index,
                     (unsigned) offset,
                     (unsigned) expected,
                     (unsigned) bytes[i]);
                return false;
            }
        }
        available -= count;
        bytes += count;
        ls->response_rx_offset += count;
        if (ls->response_rx_offset == size)
        {
            ++ls->response_rx_index;
            ls->response_rx_offset = 0;
        }
    }
    return true;
}

bool testerclientVerifyChunk(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t chunk_index,
                             testerclient_direction_e direction, uint32_t *bad_offset, uint8_t *expected,
                             uint8_t *actual)
{
    testerclient_tstate_t *ts          = tunnelGetState(t);
    const uint8_t         *ptr         = sbufGetRawPtr(buf);
    uint32_t               payload_len = sbufGetLength(buf);
    uint8_t                flow_id     = testerclientGetFlowId(t, l);

    if (payload_len != testerclientGetChunkSize(t, chunk_index))
    {
        if (bad_offset != NULL)
        {
            *bad_offset = payload_len;
        }
        return false;
    }

    if (ts->packet_mode && ts->packet_ipv4_mode)
    {
        uint8_t *packet_payload = NULL;

        if (! testerclientDecodePacketIpv4(t, buf, direction, chunk_index, &packet_payload, &payload_len))
        {
            if (bad_offset != NULL)
            {
                *bad_offset = 0;
            }
            return false;
        }

        ptr = packet_payload;
    }

    for (uint32_t i = 0; i < payload_len; ++i)
    {
        uint8_t expected_byte = testerclientPatternByte(i, chunk_index, flow_id, direction);
        if (ptr[i] != expected_byte)
        {
            if (bad_offset != NULL)
            {
                *bad_offset = i;
            }
            if (expected != NULL)
            {
                *expected = expected_byte;
            }
            if (actual != NULL)
            {
                *actual = ptr[i];
            }
            return false;
        }
    }

    return true;
}

bool testerclientScheduleRequestSend(tunnel_t *t, line_t *l, testerclient_lstate_t *ls)
{
    if (ls->terminal_failure || ls->request_send_scheduled || ls->request_complete || ! ls->request_ready)
        return true;
    const testerclient_tstate_t *ts = tunnelGetState(t);
    if (ts->packet_mode ? ls->packet_paused : tunnelProduceUpstream(t, l) != kTunnelFlowProceed)
        return true;

    // A pressure wake may split the burst. Only its last slice spends the delay.
    const bool split = ls->split_payloads_sent != 0 && ls->split_payloads_sent >= ts->split_payload_burst;
    if (split)
        ls->split_payloads_sent = 0;
    ls->request_send_scheduled = true;
    const line_task_submit_result_e result =
        split ? lineScheduleDelayedTask(l, testerclientRequestSendTask, ts->split_payload_delay_ms, t, NULL)
              : lineScheduleTask(l, testerclientRequestSendTask, t, NULL);
    if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
    {
        ls->request_send_scheduled = false;
        testerclientFail(t, l, "failed to schedule request progress");
        return false;
    }
    assert(result == (split && ts->split_payload_delay_ms ? kLineTaskSubmitTimerArmed : kLineTaskSubmitAcceptedAsync));
    return true;
}

void testerclientOnProduce(tunnel_t *t, line_t *l)
{
    discard testerclientScheduleRequestSend(t, l, lineGetState(l, t));
}

void testerclientBurstSettled(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls  = lineGetState(l, t);
    ls->request_send_scheduled = false;
    if (l->is_packet_line)
        discard testerclientScheduleRequestSend(t, l, ls);
    else if (ls->close_after_request)
        testerclientCloseVerified(t, l);
}

void testerclientRequestSendTask(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls   = lineGetState(l, t);
    buffer_pool_t         *pool = lineGetBufferPool(l);
    testerclient_tstate_t *ts   = tunnelGetState(t);

    /* Keep the sender reserved through delivery and any split delay. */
    if (! ls->request_send_scheduled || ls->terminal_failure)
        return;

    const uint8_t chunk_count = testerclientGetChunkCount(t);

    size_t bytes = 0;
    for (unsigned count = 0; count < 64 && bytes < kTunnelPayloadHandoffBytes && ls->request_tx_index < chunk_count;
         ++count)
    {
        if (ts->packet_mode)
        {
            if (ls->packet_paused || ! tunnelDispatchCanStartBatch(l))
                break;
        }
        else if (tunnelProduceUpstream(t, l) != kTunnelFlowProceed)
        {
            ls->request_send_scheduled = false;
            return;
        }
        uint32_t chunk_size = testerclientGetChunkSize(t, ls->request_tx_index);
        uint32_t remaining  = chunk_size - ls->request_tx_offset;
        uint32_t max_len    = min(bufferpoolGetLargeBufferSize(pool), (uint32_t) kTunnelPayloadHandoffBytes);

        if (ts->max_payload_size > 0 && ts->max_payload_size < max_len)
        {
            max_len = ts->max_payload_size;
        }

        if (max_len == 0)
        {
            // Category D: a buffer pool that cannot hold a single payload byte
            // is broken validated state, not a test verdict.
            LOGF("TesterClient: large buffer pool reports zero writable payload capacity");
            abortProgramNow(1);
        }

        uint32_t payload_len = (remaining < max_len) ? remaining : max_len;
        sbuf_t  *buf         = testerclientCreatePayload(
            t, l, ls->request_tx_index, ls->request_tx_offset, payload_len, kTesterClientDirectionRequest);

        ls->request_tx_offset += payload_len;
        bytes += payload_len;
        if (ls->request_tx_offset == chunk_size)
        {
            ls->request_tx_index += 1;
            ls->request_tx_offset = 0;
        }

        /* Publish completion before the peer can reply. */
        ls->request_complete = ls->request_tx_index == chunk_count;
        tunnelNextUpstreamPayload(t, l, buf);
        if (ts->packet_mode)
        {
            if (ls->terminal_failure)
                break;
            // UDP integrity fixtures can pace whole packets across a bridge.
            if (! ts->split_payload_delay_ms)
                continue;
        }
        else if (! ts->max_payload_size)
            break; // Let a transport on another line update pressure after each stream buffer.
        if (++ls->split_payloads_sent >= ts->split_payload_burst)
            break;
    }

    if (ts->packet_mode)
    {
        if (ls->request_complete || ls->terminal_failure || ! tunnelNotifyDelivery(t, l, true, false))
            ls->request_send_scheduled = false;
        return;
    }

    if (! ls->request_complete)
    {
        ls->request_send_scheduled = false;
        discard testerclientScheduleRequestSend(t, l, ls);
        return;
    }
    // A verified early response may request close as soon as the final handoff settles.
    if (! tunnelNotifyDelivery(t, l, true, false))
        ls->request_send_scheduled = false;
}

/* request_complete allows an inline reply to the last buffer. Until
 * delivery settles, a receiver can still be waiting for capacity to take that buffer. */
static bool testerclientRequestSettled(const testerclient_lstate_t *ls)
{
    return ls->request_complete && ! ls->request_send_scheduled;
}

void testerclientWatchdogTask(tunnel_t *t, line_t *l)
{
    testerclient_lstate_t *ls = lineGetState(l, t);
    const bool             settled = testerclientRequestSettled(ls);

    if (! ls->terminal_failure && (! settled || ! ls->response_complete))
    {
        LOGE("TesterClient: worker %u timed out after %u ms (request_settled=%d, response_index=%u)",
             (unsigned int) lineGetWID(l),
             (unsigned int) kTesterClientWatchdogMs,
             (int) settled,
             (unsigned int) ls->response_rx_index);

        testerclientFail(t, l, "watchdog expired before the integrity exchange completed");
        return;
    }
}

static void testerclientScheduleCompletedStreamCloseOnWorker(void *worker, void *arg1, void *arg2, void *arg3)
{
    worker_t                    *real_worker = worker;
    tunnel_t                    *t           = arg1;
    testerclient_tstate_t       *ts          = tunnelGetState(t);
    testerclient_worker_state_t *slot        = &ts->workers[real_worker->wid];

    discard arg2;
    discard arg3;

    /* Each worker owns a single stream. Finish and local close both
     * clear slot->line before this worker can run the sweep. */
    if (slot->line != NULL && slot->completed && ! slot->close_scheduled && tunnelDispatchAdmitCallback(slot->line, t))
    {
        slot->close_scheduled = true;
        const line_task_submit_result_e result =
            lineScheduleTask(slot->line, testerclientCloseCompletedStreamTask, t, NULL);
        if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
        {
            slot->close_scheduled = false;
            testerclientFail(t, slot->line, "failed to schedule completed-line close");
        }
        else
        {
            assert(result == kLineTaskSubmitAcceptedAsync);
        }
    }
}

static void testerclientScheduleCompletedStreamClose(tunnel_t *t)
{
    tunnel_chain_t *tc = tunnelGetChain(t);

    for (wid_t wi = 0; wi < tc->workers_count; ++wi)
    {
        // A line and its worker slot have the same owner worker. Queue the slot
        // inspection there so a concurrent Finish cannot destroy the line
        // between a foreign worker's pointer load and lineScheduleTask().
        if (UNLIKELY(sendWorkerMessageForceQueueWithCleanup(
                         wi, testerclientScheduleCompletedStreamCloseOnWorker, NULL, t, NULL, NULL) !=
                     kWorkerMessageSubmitAccepted))
        {
            LOGE("TesterClient: failed to schedule completed-line inspection on worker %u", (unsigned int) wi);
            if (! requestProgramShutdown(1))
            {
                LOGF("TesterClient: failed to schedule completed-line inspection on worker %u; orderly shutdown unavailable",
                     (unsigned int) wi);
                abortProgramNow(1);
            }
            return;
        }
    }
}

/*
 * Category A (expected successful completion). Kept separate from its callers so
 * no function mixes a success-path shutdown with an invariant hard abort: the
 * last completion frequently happens on a non-zero worker, which is exactly the
 * case the old off-main _Exit() broke by skipping every registered cleanup
 * callback. Callers commit their success markers first and return right after.
 */
static void testerclientRequestSuccessfulShutdown(tunnel_chain_t *tc)
{
    LOGI("TesterClient: all %u worker lines completed successfully", (unsigned int) tc->workers_count);

    if (! requestProgramShutdown(0))
    {
        LOGF("TesterClient: all worker lines completed successfully, but orderly shutdown unavailable");
        abortProgramNow(1);
    }
}

void testerclientCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    testerclient_tstate_t *ts = tunnelGetState(t);
    testerclient_worker_state_t *slot = &ts->workers[lineGetWID(l)];
    testerclient_lstate_t       *ls   = lineGetState(l, t);
    assert(! ts->packet_mode && slot->line == l);
    const bool verified   = ls->close_verified && reason == kLineCleanupNormal;
    const bool failed     = reason == kLineCleanupAbort && ! ls->terminal_failure;
    slot->line            = NULL;
    slot->close_scheduled = true;
    slot->closed          = true;
    testerclientLinestateDestroy(ls);

    /* A lost exchange must finish the test even when WW skipped Finish.
     * During worker teardown the coordinator already owns the verdict. */
    if (failed && ! wloopIsQuiescing(getCurrentWorkerLoop()))
        testerclientReportFailure(l, "stream aborted before verification settled");
    if (! verified)
        return;

    tunnel_chain_t *tc = tunnelGetChain(t);
    assert(slot->completed);
    unsigned int closed = (unsigned int) atomicIncRelaxed(&ts->closed_workers) + 1U;
    if (closed == (unsigned int) tc->workers_count)
    {
        LOGI("TesterClient: all %u worker lines closed successfully", (unsigned int) tc->workers_count);
        testerclientRequestSuccessfulShutdown(tc);
        return;
    }
}

void testerclientCloseCompletedStreamTask(tunnel_t *t, line_t *l)
{
    testerclient_tstate_t       *ts   = tunnelGetState(t);
    testerclient_worker_state_t *slot = &ts->workers[lineGetWID(l)];
    testerclient_lstate_t       *ls   = lineGetState(l, t);

    assert(slot->line == l && ! slot->closed);
    discard slot;

    if (! ls->response_complete)
    {
        // Category D: this task is only ever scheduled for a completed worker,
        // so reaching it unverified is a scheduler-logic violation.
        LOGF("TesterClient: scheduled close before response verification completed");
        abortProgramNow(1);
    }

    if (! testerclientRequestSettled(ls))
    {
        /* An early verified reply can precede the last request bytes.
         * The existing sender, peer Finish or original watchdog settles
         * the stream. A held producer waits for its retry without polling. */
        ls->close_after_request = true;
        return;
    }

    testerclientCloseVerified(t, l);
}

void testerclientMarkWorkerComplete(tunnel_t *t, line_t *l)
{
    testerclient_tstate_t       *ts   = tunnelGetState(t);
    testerclient_worker_state_t *slot = &ts->workers[lineGetWID(l)];
    tunnel_chain_t              *tc   = tunnelGetChain(t);
    unsigned int                 done;

    if (slot->completed)
    {
        return;
    }

    slot->completed = true;
    if (ts->packet_mode)
    {
        slot->line = NULL;
    }

    done = (unsigned int) atomicIncRelaxed(&ts->completed_workers) + 1U;

    LOGI("TesterClient: worker %u completed integrity round-trip", (unsigned int) lineGetWID(l));

    if (done == (unsigned int) tc->workers_count)
    {
        if (! ts->packet_mode)
        {
            testerclientScheduleCompletedStreamClose(t);
            return;
        }

        testerclientRequestSuccessfulShutdown(tc);
        return;
    }
}
