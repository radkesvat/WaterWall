#include "structure.h"
#include "tunnel_progress.h"

#include "loggers/network_logger.h"

// Kept in its own block below the logger: device_flow_affinity.h pulls in the
// internal logger, and whichever logger a translation unit sees first is the
// one every LOGx in it reports to.

static const uint32_t kTesterServerChunkSizes[kTesterServerChunkCount] = {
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

static const uint32_t kTesterServerPacketChunkSizes[kTesterServerChunkCount] = {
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

static const uint32_t kTesterServerPacketIpv4ChunkSizes[kTesterServerChunkCount] = {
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

static const uint32_t kTesterServerPacketIpv4TransportChunkSizes[kTesterServerChunkCount] = {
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
    // TesterClient sends a sequence for each worker, with flow IDs 0 through 253.
    kTesterServerFlowCount                   = 254,
    kTesterServerResponseBatch               = 64,
    kTesterServerPacketIpv4RequestSourcePort = 40123,
    kTesterServerPacketIpv4RequestDestPort   = 40234,
    // Minimal IPv4 header plus the two transport ports: everything the shared
    // flow-affinity hash reads for a port-carrying transport.
    kTesterServerPacketIpv4AffinityProbeSize = 24,
    kTesterServerPacketIpv4AffinityPortScan  = 4096
};

static inline uint16_t testerserverPacketIpv4HeaderLength(void)
{
    return (uint16_t) sizeof(struct ip_hdr);
}

static uint16_t testerserverPacketIpv4TransportHeaderLength(const testerserver_tstate_t *ts)
{
    switch (ts->packet_ipv4_transport)
    {
    case kTesterServerPacketIpv4TransportTcp:
        return (uint16_t) sizeof(struct tcp_hdr);
    case kTesterServerPacketIpv4TransportUdp:
        return (uint16_t) sizeof(struct udp_hdr);
    case kTesterServerPacketIpv4TransportIcmp:
        return (uint16_t) sizeof(struct icmp_echo_hdr);
    default:
        return 0;
    }
}

static uint16_t testerserverPacketIpv4PayloadOffset(const testerserver_tstate_t *ts)
{
    return testerserverPacketIpv4HeaderLength() + testerserverPacketIpv4TransportHeaderLength(ts);
}

static inline const uint32_t *testerserverGetChunkTable(tunnel_t *t)
{
    testerserver_tstate_t *ts = tunnelGetState(t);

    if (! ts->packet_mode)
    {
        return kTesterServerChunkSizes;
    }

    if (ts->packet_ipv4_mode && ts->packet_ipv4_transport != kTesterServerPacketIpv4TransportNone)
    {
        return kTesterServerPacketIpv4TransportChunkSizes;
    }

    return ts->packet_ipv4_mode ? kTesterServerPacketIpv4ChunkSizes : kTesterServerPacketChunkSizes;
}

static uint8_t testerserverFlowMarker(uint8_t flow_id, testerserver_direction_e direction)
{
    return (uint8_t) (flow_id ^ ((direction == kTesterServerDirectionResponse) ? 0xC3U : 0x3CU));
}

static uint8_t testerserverPatternByte(uint32_t offset, uint8_t chunk_index, uint8_t flow_id,
                                       testerserver_direction_e direction)
{
    // The first request byte encodes the client-selected flow id so this chain end
    // can verify and mirror the sequence independently of its local worker id.
    if (chunk_index == 0 && offset == 0)
    {
        return testerserverFlowMarker(flow_id, direction);
    }

    uint32_t value = offset;
    value ^= value >> 13;
    value *= 0x45d9f3bu;
    value ^= ((uint32_t) chunk_index + 1U) * 0x27d4eb2du;
    value ^= ((uint32_t) flow_id + 1U) * 0x165667b1u;
    value ^= (direction == kTesterServerDirectionResponse) ? 0xA5A5A5A5u : 0x5A5A5A5Au;
    value ^= value >> 16;
    return (uint8_t) value;
}

static uint8_t testerserverDecodeFlowId(uint8_t marker, testerserver_direction_e direction)
{
    return (uint8_t) (marker ^ ((direction == kTesterServerDirectionResponse) ? 0xC3U : 0x3CU));
}

static uint8_t testerserverGetFlowId(tunnel_t *t, line_t *l)
{
    testerserver_lstate_t *ls = lineGetState(l, t);

    return ls->flow_id;
}

static void testerserverFillBytesForFlow(uint8_t flow_id, uint8_t *ptr, uint32_t payload_len, uint8_t chunk_index,
                                         uint32_t chunk_offset, testerserver_direction_e direction)
{
    for (uint32_t i = 0; i < payload_len; ++i)
    {
        ptr[i] = testerserverPatternByte(chunk_offset + i, chunk_index, flow_id, direction);
    }
}

static void testerserverFillPayloadForFlow(uint8_t flow_id, sbuf_t *buf, uint8_t chunk_index, uint32_t chunk_offset,
                                           testerserver_direction_e direction)
{
    uint32_t payload_len = sbufGetLength(buf);
    uint8_t *ptr         = sbufGetMutablePtr(buf);

    testerserverFillBytesForFlow(flow_id, ptr, payload_len, chunk_index, chunk_offset, direction);
}

static void testerserverPacketIpv4DirectionAddrs(const testerserver_tstate_t *ts, testerserver_direction_e direction,
                                                 uint32_t *src_addr, uint32_t *dest_addr)
{
    if (direction == kTesterServerDirectionRequest)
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
static uint16_t testerserverPacketIpv4WorkerSourcePort(const testerserver_tstate_t *ts)
{
    if (! ts->packet_ipv4_worker_affine_flow)
    {
        return (uint16_t) kTesterServerPacketIpv4RequestSourcePort;
    }

    const wid_t wid = getCurrentWorkerWID();
    uint8_t     probe[kTesterServerPacketIpv4AffinityProbeSize];

    memoryZero(probe, sizeof(probe));
    probe[0] = 0x45;
    probe[9] = ts->packet_ipv4_protocol;
    // The hash only trusts bytes inside the declared total length, so the probe
    // has to declare its own size or its ports are not read at all.
    PUT_BE16(probe + 2, (uint16_t) kTesterServerPacketIpv4AffinityProbeSize);
    memoryCopy(probe + 12, &ts->packet_ipv4_source_addr, sizeof(ts->packet_ipv4_source_addr));
    memoryCopy(probe + 16, &ts->packet_ipv4_dest_addr, sizeof(ts->packet_ipv4_dest_addr));
    PUT_BE16(probe + 22, (uint16_t) kTesterServerPacketIpv4RequestDestPort);

    for (uint32_t offset = 0; offset < kTesterServerPacketIpv4AffinityPortScan; ++offset)
    {
        const uint16_t candidate = (uint16_t) (kTesterServerPacketIpv4RequestSourcePort + offset);
        wid_t          selected  = 0;

        if (candidate == (uint16_t) kTesterServerPacketIpv4RequestDestPort)
        {
            continue;
        }

        PUT_BE16(probe + 20, candidate);

        if (deviceFlowAffineWID(probe, sizeof(probe), &selected) && selected == wid)
        {
            return candidate;
        }
    }

    LOGF("TesterServer: no request source port in the scan window maps to worker %u", (unsigned int) wid);
    abortProgramNow(1);
}

static void testerserverPacketIpv4DirectionPorts(const testerserver_tstate_t *ts, testerserver_direction_e direction,
                                                 uint16_t *src_port, uint16_t *dest_port)
{
    const uint16_t request_source_port = testerserverPacketIpv4WorkerSourcePort(ts);

    if (direction == kTesterServerDirectionRequest)
    {
        *src_port  = request_source_port;
        *dest_port = (uint16_t) kTesterServerPacketIpv4RequestDestPort;
        return;
    }

    *src_port  = (uint16_t) kTesterServerPacketIpv4RequestDestPort;
    *dest_port = request_source_port;
}

static void testerserverWritePacketIpv4Header(testerserver_tstate_t *ts, sbuf_t *buf,
                                              testerserver_direction_e direction)
{
    uint8_t       *packet     = sbufGetMutablePtr(buf);
    struct ip_hdr *ipheader   = (struct ip_hdr *) packet;
    uint32_t       src_addr   = 0;
    uint32_t       dest_addr  = 0;
    uint16_t       packet_len = (uint16_t) sbufGetLength(buf);
    uint16_t       header_len = testerserverPacketIpv4HeaderLength();
    uint16_t       packet_id  = (uint16_t) (atomicAdd(&ts->packet_ipv4_identification, 1U) + 1U);

    testerserverPacketIpv4DirectionAddrs(ts, direction, &src_addr, &dest_addr);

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

static void testerserverWritePacketIpv4Transport(testerserver_tstate_t *ts, sbuf_t *buf, uint8_t chunk_index,
                                                 testerserver_direction_e direction)
{
    uint8_t *packet        = sbufGetMutablePtr(buf);
    uint8_t *transport     = packet + testerserverPacketIpv4HeaderLength();
    uint16_t transport_len = (uint16_t) (sbufGetLength(buf) - testerserverPacketIpv4HeaderLength());
    uint16_t src_port      = 0;
    uint16_t dest_port     = 0;

    testerserverPacketIpv4DirectionPorts(ts, direction, &src_port, &dest_port);

    switch (ts->packet_ipv4_transport)
    {
    case kTesterServerPacketIpv4TransportTcp: {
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
    case kTesterServerPacketIpv4TransportUdp: {
        struct udp_hdr *udpheader = (struct udp_hdr *) transport;

        memoryZero(udpheader, sizeof(*udpheader));
        udpheader->src  = lwip_htons(src_port);
        udpheader->dest = lwip_htons(dest_port);
        udpheader->len  = lwip_htons(transport_len);
        return;
    }
    case kTesterServerPacketIpv4TransportIcmp: {
        struct icmp_echo_hdr *icmpheader = (struct icmp_echo_hdr *) transport;

        memoryZero(icmpheader, sizeof(*icmpheader));
        ICMPH_TYPE_SET(icmpheader, direction == kTesterServerDirectionRequest ? ICMP_ECHO : ICMP_ER);
        ICMPH_CODE_SET(icmpheader, 0);
        icmpheader->id    = lwip_htons(0x5151U);
        icmpheader->seqno = lwip_htons(chunk_index);
        return;
    }
    default:
        return;
    }
}

static bool testerserverVerifyPacketIpv4Transport(testerserver_tstate_t *ts, sbuf_t *buf, uint8_t chunk_index,
                                                  testerserver_direction_e direction)
{
    uint8_t       *packet             = sbufGetMutablePtr(buf);
    struct ip_hdr *ipheader           = (struct ip_hdr *) packet;
    uint8_t       *transport          = packet + testerserverPacketIpv4HeaderLength();
    uint16_t       transport_len      = (uint16_t) (sbufGetLength(buf) - testerserverPacketIpv4HeaderLength());
    uint16_t       src_port           = 0;
    uint16_t       dest_port          = 0;
    uint16_t       transport_checksum = 0;

    if (ts->packet_ipv4_transport == kTesterServerPacketIpv4TransportNone)
    {
        return true;
    }

    testerserverPacketIpv4DirectionPorts(ts, direction, &src_port, &dest_port);

    switch (ts->packet_ipv4_transport)
    {
    case kTesterServerPacketIpv4TransportTcp: {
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
    case kTesterServerPacketIpv4TransportUdp: {
        struct udp_hdr *udpheader = (struct udp_hdr *) transport;

        if (transport_len < sizeof(*udpheader) || udpheader->src != lwip_htons(src_port) ||
            udpheader->dest != lwip_htons(dest_port) || udpheader->len != lwip_htons(transport_len))
        {
            return false;
        }
        transport_checksum = udpheader->chksum;
        break;
    }
    case kTesterServerPacketIpv4TransportIcmp: {
        struct icmp_echo_hdr *icmpheader    = (struct icmp_echo_hdr *) transport;
        uint8_t               expected_type = direction == kTesterServerDirectionRequest ? ICMP_ECHO : ICMP_ER;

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

    // Stateless flow trials must all verify the original bytes, including a bad checksum.
    const bool ip_checksum_matches = IPH_CHKSUM(ipheader) == ip_checksum;
    IPH_CHKSUM_SET(ipheader, ip_checksum);

    uint16_t computed_transport_checksum;
    switch (ts->packet_ipv4_transport)
    {
    case kTesterServerPacketIpv4TransportTcp:
        computed_transport_checksum            = ((struct tcp_hdr *) transport)->chksum;
        ((struct tcp_hdr *) transport)->chksum = transport_checksum;
        break;
    case kTesterServerPacketIpv4TransportUdp:
        computed_transport_checksum            = ((struct udp_hdr *) transport)->chksum;
        ((struct udp_hdr *) transport)->chksum = transport_checksum;
        break;
    case kTesterServerPacketIpv4TransportIcmp:
        computed_transport_checksum                  = ((struct icmp_echo_hdr *) transport)->chksum;
        ((struct icmp_echo_hdr *) transport)->chksum = transport_checksum;
        break;
    default:
        return false;
    }
    return ip_checksum_matches && computed_transport_checksum == transport_checksum;
}

static bool testerserverDecodePacketIpv4(tunnel_t *t, sbuf_t *buf, testerserver_direction_e direction,
                                         uint8_t chunk_index, uint8_t **payload_ptr, uint32_t *payload_len)
{
    testerserver_tstate_t *ts             = tunnelGetState(t);
    const uint32_t         packet_len     = sbufGetLength(buf);
    const uint16_t         header_len     = testerserverPacketIpv4HeaderLength();
    const uint16_t         payload_offset = testerserverPacketIpv4PayloadOffset(ts);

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
    testerserverPacketIpv4DirectionAddrs(ts, direction, &expected_src, &expected_dest);

    if ((ipheader->src.addr != expected_src) || (ipheader->dest.addr != expected_dest))
    {
        return false;
    }

    if (! testerserverVerifyPacketIpv4Transport(ts, buf, chunk_index, direction))
    {
        return false;
    }

    *payload_ptr = sbufGetMutablePtr(buf) + payload_offset;
    *payload_len = packet_len - payload_offset;
    return true;
}

static void testerserverReportFailure(line_t *l, const char *reason)
{
    LOGE("TesterServer: worker %u failed: %s", (unsigned int) lineGetWID(l), reason);
    if (! requestProgramShutdown(1))
    {
        LOGF("TesterServer: worker %u failed: %s; orderly shutdown unavailable", (unsigned int) lineGetWID(l), reason);
        abortProgramNow(1);
    }
}

/* A local failure must retire the borrower even while shutdown waits
 * for the coordinator. A received Finish only reports the verdict. */
void testerserverFail(tunnel_t *t, line_t *l, const char *reason)
{
    testerserver_lstate_t *ls = lineGetState(l, t);
    ls->terminal_failure      = true;
    testerserverReportFailure(l, reason);
    if (! l->is_packet_line && lineCanStartWork(l, t))
        tunnelCloseFrom(t, l);
}

void testerserverCleanup(tunnel_t *t, line_t *l, line_cleanup_reason_t reason)
{
    testerserver_lstate_t *ls        = lineGetState(l, t);
    const bool             aborted   = reason == kLineCleanupAbort && ! ls->terminal_failure;
    const bool             submitted = ls->response_ready && ls->response_sent;
    testerserverLinestateDestroy(ls);
    if (! aborted || wloopIsQuiescing(getCurrentWorkerLoop()))
        return;
    if (! submitted)
    {
        testerserverReportFailure(l, "stream aborted before the exchange settled");
        return;
    }

    // The verified client can start tearing down a split carrier before this
    // worker quiesces. An Abort that precedes shutdown must still fail the run.
    LOGW("TesterServer: worker %u stream aborted after response submission", (unsigned) lineGetWID(l));
    if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
    {
        LOGF("TesterServer: worker %u stream aborted, orderly shutdown unavailable", (unsigned) lineGetWID(l));
        abortProgramNow(1);
    }
}

uint8_t testerserverGetChunkCount(tunnel_t *t)
{
    testerserver_tstate_t *ts = tunnelGetState(t);

    assert(ts->chunk_count > 0);
    assert(ts->chunk_count <= kTesterServerChunkCount);
    return ts->chunk_count;
}

uint32_t testerserverGetChunkSize(tunnel_t *t, uint8_t index)
{
    testerserver_tstate_t *ts = tunnelGetState(t);
    uint32_t               chunk_size;

    assert(index < testerserverGetChunkCount(t));
    chunk_size = testerserverGetChunkTable(t)[index];

    if (ts->packet_mode && ts->max_payload_size > 0 && chunk_size > ts->max_payload_size)
    {
        chunk_size = ts->max_payload_size;
    }

    return chunk_size;
}

uint64_t testerserverGetRemainingBytes(tunnel_t *t, uint8_t index)
{
    uint64_t        remaining   = 0;
    const uint32_t *chunk_sizes = testerserverGetChunkTable(t);

    const uint8_t chunk_count = testerserverGetChunkCount(t);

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
sbuf_t *testerserverCreatePayload(tunnel_t *t, line_t *l, uint8_t chunk_index, uint32_t chunk_offset,
                                  uint32_t payload_len, testerserver_direction_e direction)
{
    buffer_pool_t         *pool = lineGetBufferPool(l);
    testerserver_tstate_t *ts   = tunnelGetState(t);
    sbuf_t                *buf  = NULL;

    if (ts->packet_mode)
    {
        if (payload_len != testerserverGetChunkSize(t, chunk_index))
        {
            LOGF("TesterServer: packet-mode payload generation attempted to split a packet chunk");
            abortProgramNow(1);
        }

        if (payload_len > bufferpoolGetSmallBufferSize(pool))
        {
            LOGF("TesterServer: packet-mode response exceeded small buffer size");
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
        LOGF("TesterServer: stream-mode payload generation exceeded large buffer size");
        abortProgramNow(1);
    }

    sbufSetLength(buf, payload_len);

    if (ts->packet_mode && ts->packet_ipv4_mode)
    {
        const uint16_t payload_offset = testerserverPacketIpv4PayloadOffset(ts);

        if (payload_len <= payload_offset)
        {
            LOGF("TesterServer: packet-ipv4 chunk size is smaller than the configured packet headers");
            abortProgramNow(1);
        }

        testerserverWritePacketIpv4Header(ts, buf, direction);
        testerserverWritePacketIpv4Transport(ts, buf, chunk_index, direction);
        testerserverFillBytesForFlow(testerserverGetFlowId(t, l),
                                     sbufGetMutablePtr(buf) + payload_offset,
                                     payload_len - payload_offset,
                                     chunk_index,
                                     chunk_offset,
                                     direction);
        calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf));
        return buf;
    }

    testerserverFillPayloadForFlow(testerserverGetFlowId(t, l), buf, chunk_index, chunk_offset, direction);

    return buf;
}

/* A normal test sequence can cross TCP deliveries or several UDP
 * datagrams. Verify the complete item once, retaining only an offset
 * into the deterministic pattern for the next arrival. */
bool testerserverVerifyStreamInput(tunnel_t *t, line_t *l, const sbuf_t *buf)
{
    testerserver_lstate_t *ls        = lineGetState(l, t);
    const uint8_t         *bytes     = sbufGetRawPtr(buf);
    size_t                 available = sbufGetLength(buf);
    assert(! sbufIsSplice(buf));
    while (available != 0)
    {
        const uint8_t  index = ls->request_rx_index;
        const uint32_t size  = testerserverGetChunkSize(t, index);
        const uint32_t count = (uint32_t) min(available, (size_t) (size - ls->request_rx_offset));
        if (index == 0 && ls->request_rx_offset == 0)
            ls->flow_id = testerserverDecodeFlowId(bytes[0], kTesterServerDirectionRequest);
        for (uint32_t i = 0; i < count; ++i)
        {
            const uint32_t offset  = ls->request_rx_offset + i;
            const uint8_t expected = testerserverPatternByte(offset, index, ls->flow_id, kTesterServerDirectionRequest);
            if (bytes[i] != expected)
            {
                LOGE("TesterServer: worker %u request chunk %u mismatch at byte %u (expected=0x%02x actual=0x%02x)",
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
        ls->request_rx_offset += count;
        if (ls->request_rx_offset == size)
        {
            ++ls->request_rx_index;
            ls->request_rx_offset = 0;
        }
    }
    return true;
}

bool testerserverVerifyChunk(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t chunk_index,
                             testerserver_direction_e direction, uint32_t *bad_offset, uint8_t *expected,
                             uint8_t *actual)
{
    testerserver_tstate_t *ts          = tunnelGetState(t);
    testerserver_lstate_t *ls          = lineGetState(l, t);
    const uint8_t         *ptr         = sbufGetRawPtr(buf);
    uint32_t               payload_len = sbufGetLength(buf);
    uint8_t                flow_id     = ls->flow_id;

    if (payload_len != testerserverGetChunkSize(t, chunk_index))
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

        if (! testerserverDecodePacketIpv4(t, buf, direction, chunk_index, &packet_payload, &payload_len))
        {
            if (bad_offset != NULL)
            {
                *bad_offset = 0;
            }
            return false;
        }

        ptr = packet_payload;
    }

    if (direction == kTesterServerDirectionRequest && chunk_index == 0)
    {
        ls->flow_id = testerserverDecodeFlowId(ptr[0], direction);
        flow_id     = ls->flow_id;
    }

    for (uint32_t i = 0; i < payload_len; ++i)
    {
        uint8_t expected_byte = testerserverPatternByte(i, chunk_index, flow_id, direction);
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

static void queuePacketReply(tunnel_t *t, line_t *l, sbuf_t *request, uint8_t index)
{
    testerserver_lstate_t *ls = lineGetState(l, t);
    // All flows can converge on one worker. Allow one complete batch per
    // supported flow and return capacity as replies leave the queue.
    const size_t limit = (size_t) kTesterServerFlowCount * testerserverGetChunkCount(t);
    if (bufferqueueGetEntryCount(&ls->response_queue) >= limit)
    {
        lineReuseBuffer(l, request);
        testerserverFail(t, l, "packet reply queue is full");
        return;
    }

    // Construct the reply while this request's verified flow id is current.
    sbuf_t *reply =
        testerserverCreatePayload(t, l, index, 0, testerserverGetChunkSize(t, index), kTesterServerDirectionResponse);
    lineReuseBuffer(l, request);
    bufferqueuePushBack(&ls->response_queue, reply);
    testerserverScheduleResponseSend(t, l, ls);
}

static void testerserverHandlePacketStatelessRequestPayload(tunnel_t *t, line_t *l, sbuf_t *buf);

void testerserverHandlePacketRequestPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const testerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->packet_stateless)
    {
        testerserverHandlePacketStatelessRequestPayload(t, l, buf);
        return;
    }

    testerserver_lstate_t *ls          = lineGetState(l, t);
    uint32_t               bad_offset  = 0;
    uint8_t                expected    = 0;
    uint8_t                actual      = 0;
    uint8_t                chunk_count = testerserverGetChunkCount(t);

    if (ls->request_rx_index >= chunk_count)
    {
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "received extra packet-mode request payload after verification completed");
        return;
    }

    if (! testerserverVerifyChunk(
            t, l, buf, ls->request_rx_index, kTesterServerDirectionRequest, &bad_offset, &expected, &actual))
    {
        LOGE("TesterServer: worker %u packet request chunk %u mismatch (size=%zu expected_size=%u bad_offset=%u "
             "expected=0x%02x actual=0x%02x)",
             (unsigned int) lineGetWID(l),
             (unsigned int) ls->request_rx_index,
             sbufGetLength(buf),
             (unsigned int) testerserverGetChunkSize(t, ls->request_rx_index),
             (unsigned int) bad_offset,
             (unsigned int) expected,
             (unsigned int) actual);
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "packet-mode request chunk did not match the expected pattern");
        return;
    }

    const uint8_t index = ls->request_rx_index++;
    queuePacketReply(t, l, buf, index);
}

static bool testerserverInferPacketChunkIndex(tunnel_t *t, sbuf_t *buf, uint8_t *chunk_index_out)
{
    const uint8_t  chunk_count = testerserverGetChunkCount(t);
    const uint32_t payload_len = sbufGetLength(buf);

    for (uint8_t i = 0; i < chunk_count; ++i)
    {
        if (payload_len == testerserverGetChunkSize(t, i))
        {
            *chunk_index_out = i;
            return true;
        }
    }

    return false;
}

static bool testerserverVerifyStatelessPacketChunk(tunnel_t *t, line_t *l, sbuf_t *buf, uint8_t chunk_index,
                                                   uint32_t *bad_offset, uint8_t *expected, uint8_t *actual)
{
    testerserver_lstate_t *ls               = lineGetState(l, t);
    uint8_t                original_flow_id = ls->flow_id;

    if (chunk_index == 0)
    {
        return testerserverVerifyChunk(
            t, l, buf, chunk_index, kTesterServerDirectionRequest, bad_offset, expected, actual);
    }

    for (uint16_t flow_id = 0; flow_id < kTesterServerFlowCount; ++flow_id)
    {
        ls->flow_id = (uint8_t) flow_id;
        if (testerserverVerifyChunk(
                t, l, buf, chunk_index, kTesterServerDirectionRequest, bad_offset, expected, actual))
        {
            return true;
        }
    }

    ls->flow_id = original_flow_id;
    return false;
}

static void testerserverHandlePacketStatelessRequestPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    uint32_t bad_offset  = 0;
    uint8_t  expected    = 0;
    uint8_t  actual      = 0;
    uint8_t  chunk_index = 0;

    if (! testerserverInferPacketChunkIndex(t, buf, &chunk_index))
    {
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "received packet-mode stateless request with unexpected packet size");
        return;
    }

    if (! testerserverVerifyStatelessPacketChunk(t, l, buf, chunk_index, &bad_offset, &expected, &actual))
    {
        LOGE("TesterServer: worker %u packet request chunk %u mismatch (size=%zu expected_size=%u bad_offset=%u "
             "expected=0x%02x actual=0x%02x)",
             (unsigned int) lineGetWID(l),
             (unsigned int) chunk_index,
             sbufGetLength(buf),
             (unsigned int) testerserverGetChunkSize(t, chunk_index),
             (unsigned int) bad_offset,
             (unsigned int) expected,
             (unsigned int) actual);
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "packet-mode stateless request chunk did not match the expected pattern");
        return;
    }

    queuePacketReply(t, l, buf, chunk_index);
}

static bool packetReplyReady(const testerserver_lstate_t *ls)
{
    return ! ls->packet_paused && bufferqueueGetEntryCount(&ls->response_queue) != 0;
}

void testerserverScheduleResponseSend(tunnel_t *t, line_t *l, testerserver_lstate_t *ls)
{
    const testerserver_tstate_t *ts = tunnelGetState(t);
    if (ls->terminal_failure || ls->response_send_scheduled)
        return;

    if (ts->packet_mode)
    {
        if (! packetReplyReady(ls))
            return;
    }
    else if (ls->response_sent || (! ts->streaming_response && ! ls->response_ready) ||
             ls->response_tx_index >= ls->request_rx_index || tunnelProduceDownstream(t, l) != kTunnelFlowProceed)
        return;

    // A queued request can extend the prefix, but cannot bypass a split delay.
    const bool split = ! ts->packet_mode && ts->max_payload_size && ls->split_payloads_sent >= ts->split_payload_burst;
    if (split)
        ls->split_payloads_sent = 0;
    ls->response_send_scheduled = true;
    const line_task_submit_result_e result =
        split ? lineScheduleDelayedTask(l, testerserverResponseSendTask, ts->split_payload_delay_ms, t, NULL)
              : lineScheduleTask(l, testerserverResponseSendTask, t, NULL);
    if (UNLIKELY(result == kLineTaskSubmitRejectedSettled))
    {
        ls->response_send_scheduled = false;
        LOGE("TesterServer: failed to schedule response progress");
        testerserverFail(t, l, "response progress task admission failed");
    }
    else
    {
        assert(result ==
               (split && ts->split_payload_delay_ms ? kLineTaskSubmitTimerArmed : kLineTaskSubmitAcceptedAsync));
    }
}

static void continueResponseSend(tunnel_t *t, line_t *l, testerserver_lstate_t *ls)
{
    ls->response_send_scheduled = false;
    if (ls->response_tx_index == ls->request_rx_index && ! tunnelPayloadPending(l, true))
        ls->split_payloads_sent = 0;
    testerserverScheduleResponseSend(t, l, ls);
}

void testerserverOnProduce(tunnel_t *t, line_t *l)
{
    continueResponseSend(t, l, lineGetState(l, t));
}

void testerserverPacketSettled(tunnel_t *t, line_t *l)
{
    testerserver_lstate_t *ls   = lineGetState(l, t);
    ls->response_send_scheduled = false;
    testerserverScheduleResponseSend(t, l, ls);
}

void testerserverResponseSendTask(tunnel_t *t, line_t *l)
{
    testerserver_lstate_t *ls = lineGetState(l, t);
    if (ls->terminal_failure || ! ls->response_send_scheduled)
    {
        return;
    }

    testerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->packet_mode)
    {
        for (unsigned count = 0; count < kTesterServerResponseBatch && ! ls->terminal_failure && packetReplyReady(ls);
             ++count)
        {
            if (! tunnelDispatchCanStartBatch(l))
            {
                // A queued Pause must take effect before sending another reply.
                ls->response_send_scheduled = tunnelNotifyDelivery(t, l, false, false);
                return;
            }

            sbuf_t *buf = bufferqueuePopFront(&ls->response_queue);
            if (! lineCallWithRefWithBuf(l, tunnelPrevDownstreamPayload, t, buf))
            {
                LOGF("TesterServer: packet line died during packet-mode response send");
                abortProgramNow(1);
            }
        }
        testerserverPacketSettled(t, l);
        return;
    }

    buffer_pool_t *pool        = lineGetBufferPool(l);
    const uint8_t  chunk_count = testerserverGetChunkCount(t);
    size_t         bytes       = 0;
    for (unsigned count = 0; count < kTesterServerResponseBatch && bytes < kTunnelPayloadHandoffBytes &&
                             ls->response_tx_index < ls->request_rx_index;
         ++count)
    {
        if (tunnelProduceDownstream(t, l) != kTunnelFlowProceed)
        {
            ls->response_send_scheduled = false;
            return;
        }
        uint32_t chunk_size = testerserverGetChunkSize(t, ls->response_tx_index);
        uint32_t remaining  = chunk_size - ls->response_tx_offset;
        uint32_t max_len    = min(bufferpoolGetLargeBufferSize(pool), (uint32_t) kTunnelPayloadHandoffBytes);

        if (ts->max_payload_size > 0 && ts->max_payload_size < max_len)
        {
            max_len = ts->max_payload_size;
        }

        if (max_len == 0)
        {
            // Category D: a buffer pool that cannot hold a single payload byte
            // is broken validated state, not a test verdict.
            LOGF("TesterServer: large buffer pool reports zero writable payload capacity");
            abortProgramNow(1);
        }

        uint32_t payload_len = (remaining < max_len) ? remaining : max_len;
        sbuf_t  *buf         = testerserverCreatePayload(
            t, l, ls->response_tx_index, ls->response_tx_offset, payload_len, kTesterServerDirectionResponse);

        ls->response_tx_offset += payload_len;
        bytes += payload_len;
        if (ls->response_tx_offset == chunk_size)
        {
            ls->response_tx_index += 1;
            ls->response_tx_offset = 0;
            /* A receiver accepting the last byte may immediately finish the stream. */
            ls->response_sent = ls->response_tx_index == chunk_count;
        }

        tunnelPrevDownstreamPayload(t, l, buf);
        // Give other lines a turn to propagate pressure between ordinary responses.
        if (ts->max_payload_size == 0 || ++ls->split_payloads_sent >= ts->split_payload_burst)
            break;
    }
    if (ls->response_sent)
    {
        ls->response_send_scheduled = false;
        return;
    }
    // A returning request may still be queued at a relay. Keep the slice
    // count through the yield without waiting for all uploads to drain.
    if (ts->max_payload_size && ls->response_tx_index == ls->request_rx_index && tunnelPayloadPending(l, true))
    {
        if (tunnelYieldDownstreamProducer(t, l) == kTunnelFlowStopped)
            ls->response_send_scheduled = false;
        return;
    }
    continueResponseSend(t, l, ls);
}
