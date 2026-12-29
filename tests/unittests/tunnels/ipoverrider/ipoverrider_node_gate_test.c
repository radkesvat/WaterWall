/*
 * Covers: Verifies the root-level `IpOverrider` `chance` and `only120` gates control the complete
 * source/destination rewrite action in both directions, including the exact 120-byte boundary, unchanged
 * forwarding, and round-robin cursor behavior when either gate rejects a packet.
 * Cases: testChanceZeroSkipsEntireNodeAction, testChanceGateStateIsIndependentPerWorkerAndDirection,
 * testCleanTcpRewriteComposition, testCleanUdpRewriteAndZeroChecksum,
 * testExistingFullRecalculationRequestPreserved, testOnly120GatesEntireNodeAction,
 * testUnchangedAddressHandling, testRejectionAndMalformedPackets, invalid constructor settings
 * CTest: waterwall.ipoverrider_node_gate_unit
 */
#include "IpOverrider/structure.h"

#include "fixtures/packet_workers.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "wchecksum.h"
#include "wlibc.h"

static unsigned int forwarded_upstream;
static unsigned int forwarded_downstream;
static line_t      *forwarded_line;
static sbuf_t      *forwarded_buffer;

static input_result_t recordUpstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++forwarded_upstream;
    forwarded_line   = l;
    forwarded_buffer = buf;
    return kInputReady;
}

static input_result_t recordDownstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    ++forwarded_downstream;
    forwarded_line   = l;
    forwarded_buffer = buf;
    return kInputReady;
}

static tunnel_t *createConfiguredTunnel(int chance, bool only120, node_t *node)
{
    char settings_json[1024];
    snprintf(settings_json,
             sizeof(settings_json),
             "{"
             "\"chance\":%d,"
             "\"only120\":%s,"
             "\"up\":{"
             "\"source-ip\":{\"ipv4\":[\"198.51.100.10\",\"198.51.100.11\"]},"
             "\"dest-ip\":{\"ipv4\":\"198.51.100.20\"}"
             "},"
             "\"down\":{"
             "\"source-ip\":{\"ipv4\":\"198.51.100.30\"},"
             "\"dest-ip\":{\"ipv4\":\"198.51.100.40\"}"
             "}"
             "}",
             chance,
             only120 ? "true" : "false");

    cJSON *settings = cJSON_Parse(settings_json);
    require(settings != NULL, "failed to parse IpOverrider test settings");

    *node       = (node_t) {.type = (char *) "IpOverrider", .node_settings_json = settings};
    tunnel_t *t = ipoverriderCreate(node);
    require(t != NULL, "failed to create IpOverrider test tunnel");

    return t;
}

static sbuf_t *createIpv4TcpPacket(uint16_t total_len)
{
    require(total_len >= sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
            "IPv4 TCP test packet is shorter than headers");

    sbuf_t *buf = sbufCreate(512);
    require(buf != NULL, "failed to allocate IPv4 TCP packet buffer");
    sbufSetLength(buf, total_len);

    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, total_len);

    struct ip_hdr  *ipheader  = (struct ip_hdr *) raw;
    struct tcp_hdr *tcpheader = (struct tcp_hdr *) (raw + sizeof(struct ip_hdr));

    IPH_VHL_SET(ipheader, 4, sizeof(*ipheader) / 4U);
    IPH_LEN_SET(ipheader, lwip_htons(total_len));
    IPH_TTL_SET(ipheader, 64);
    IPH_PROTO_SET(ipheader, IP_PROTO_TCP);
    ipheader->src.addr  = PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1));
    ipheader->dest.addr = PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2));

    tcpheader->src  = lwip_htons(12345);
    tcpheader->dest = lwip_htons(80);
    TCPH_HDRLEN_FLAGS_SET(tcpheader, sizeof(struct tcp_hdr) / 4U, TCP_ACK);

    for (size_t i = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr); i < total_len; ++i)
    {
        raw[i] = (uint8_t) (i + 1);
    }

    require(calcFullPacketChecksum(raw, total_len), "failed to compute initial TCP checksums");
    return buf;
}

static sbuf_t *createIpv4UdpPacket(uint16_t total_len)
{
    require(total_len >= sizeof(struct ip_hdr) + sizeof(struct udp_hdr),
            "IPv4 UDP test packet is shorter than headers");

    sbuf_t *buf = sbufCreate(512);
    require(buf != NULL, "failed to allocate IPv4 UDP packet buffer");
    sbufSetLength(buf, total_len);

    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, total_len);

    struct ip_hdr  *ipheader  = (struct ip_hdr *) raw;
    struct udp_hdr *udpheader = (struct udp_hdr *) (raw + sizeof(struct ip_hdr));

    IPH_VHL_SET(ipheader, 4, sizeof(*ipheader) / 4U);
    IPH_LEN_SET(ipheader, lwip_htons(total_len));
    IPH_TTL_SET(ipheader, 64);
    IPH_PROTO_SET(ipheader, IP_PROTO_UDP);
    ipheader->src.addr  = PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1));
    ipheader->dest.addr = PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2));

    udpheader->src  = lwip_htons(5000);
    udpheader->dest = lwip_htons(5001);
    udpheader->len  = lwip_htons((u16_t) (total_len - sizeof(struct ip_hdr)));

    for (size_t i = sizeof(struct ip_hdr) + sizeof(struct udp_hdr); i < total_len; ++i)
    {
        raw[i] = (uint8_t) (i + 10);
    }

    require(calcFullPacketChecksum(raw, total_len), "failed to compute initial UDP checksums");
    return buf;
}

static void requirePacketAddresses(sbuf_t *buf, uint32_t expected_source, uint32_t expected_dest, const char *message)
{
    const struct ip_hdr *ipheader = (const struct ip_hdr *) sbufGetRawPtr(buf);
    require(ipheader->src.addr == expected_source && ipheader->dest.addr == expected_dest, message);
}

static void bindRecordingNeighbors(tunnel_t *t, tunnel_t **prev_out, tunnel_t **next_out)
{
    tunnel_t *prev = tunnelCreate(NULL, 0, 0);
    tunnel_t *next = tunnelCreate(NULL, 0, 0);
    require(prev != NULL && next != NULL, "failed to create recording neighbors");

    prev->fnPayloadD = recordDownstream;
    next->fnPayloadU = recordUpstream;
    tunnelBind(prev, t);
    tunnelBind(t, next);

    tunnel_t *path[] = {prev, t, next};
    discard   twfChainCreateForWorkers(path, ARRAY_SIZE(path), true, 2);

    *prev_out = prev;
    *next_out = next;
}

static void resetForwardingRecord(void)
{
    forwarded_upstream   = 0;
    forwarded_downstream = 0;
    forwarded_line       = NULL;
    forwarded_buffer     = NULL;
}

static unsigned forwarded_controls;

static void recordControl(tunnel_t *t, line_t *line)
{
    require(tunnelchainIsWorkerPacketLine(t->chain, line) && lineIsOnCurrentWorker(line),
            "control changed packet line or worker");
    ++forwarded_controls;
}

static void testPacketLifecycle(void)
{
    node_t    node;
    tunnel_t *t = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev, *next;
    bindRecordingNeighbors(t, &prev, &next);
    prev->fnInitD = prev->fnEstD = prev->fnPacketPauseD = prev->fnPacketResumeD = prev->fnFinishD = recordControl;
    next->fnInitU = next->fnEstU = next->fnPacketPauseU = next->fnPacketResumeU = next->fnFinishU = recordControl;
    for (wid_t wid = 0; wid < 2; ++wid)
    {
        testWorkerBindWID(wid);
        line_t *packet     = tunnelchainGetWorkerPacketLine(t->chain, wid);
        forwarded_controls = 0;
        tunnelNextUpstreamInit(prev, packet);
        tunnelNextUpstreamEst(prev, packet);
        tunnelPrevDownstreamInit(next, packet);
        tunnelPrevDownstreamEst(next, packet);
        for (unsigned repeat = 0; repeat < 2; ++repeat)
        {
            tunnelPacketNextUpstreamPause(prev, packet);
            tunnelPacketPrevDownstreamPause(next, packet);
            tunnelPacketNextUpstreamResume(prev, packet);
            tunnelPacketPrevDownstreamResume(next, packet);
        }
        tunnelNextUpstreamFinish(prev, packet);
        tunnelPrevDownstreamFinish(next, packet);
        require(forwarded_controls == 14 && lineIsAlive(packet), "packet controls changed persistence or direction");
    }
    testWorkerBindWID(0);
    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testChanceZeroSkipsEntireNodeAction(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(0, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    ipoverrider_tstate_t *state = tunnelGetState(t);
    require(state->chance == 0, "root-level chance=0 was not parsed");
    require(! state->only120, "root-level only120=false was not parsed");

    line_t *line = tunnelchainGetWorkerPacketLine(t->chain, 0);
    sbuf_t *buf  = createIpv4TcpPacket(60);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1)),
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2)),
                           "chance=0 partially rewrote the upstream packet");
    require(! sbufGetRecalculateChecksum(buf), "chance=0 modified checksum recalculation flag");
    require(atomicLoadRelaxed(&(state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource].ov_4_rr_cursor)) == 0,
            "chance=0 advanced a rule's round-robin cursor");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "chance=0 did not forward the upstream packet unchanged");
    sbufDestroy(buf);

    buf = createIpv4UdpPacket(60);
    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1)),
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2)),
                           "chance=0 partially rewrote the downstream packet");
    require(! sbufGetRecalculateChecksum(buf), "chance=0 modified downstream checksum recalculation flag");
    require(forwarded_downstream == 1 && forwarded_upstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "chance=0 did not forward the downstream packet unchanged");
    sbufDestroy(buf);

    /* Pre-existing true flag preserved on chance=0 */
    buf = createIpv4TcpPacket(60);
    sbufSetRecalculateChecksum(buf, true);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(sbufGetRecalculateChecksum(buf), "chance=0 cleared pre-existing recalculate_checksum flag");
    sbufDestroy(buf);

    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testChanceGateStateIsIndependentPerWorkerAndDirection(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(50, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    ipoverrider_tstate_t *state = tunnelGetState(t);
    require(state->worker_gate_count == 2, "IpOverrider did not allocate one percentage-gate slot per worker");
    require(state->worker_gates != NULL, "IpOverrider percentage-gate storage is missing");

    line_t *worker_zero_line = tunnelchainGetWorkerPacketLine(t->chain, 0);
    line_t *worker_one_line  = tunnelchainGetWorkerPacketLine(t->chain, 1);

    uint64_t worker_zero_up   = state->worker_gates[0].direction[kIpOverriderDirectionUp].state;
    uint64_t worker_zero_down = state->worker_gates[0].direction[kIpOverriderDirectionDown].state;
    uint64_t worker_one_up    = state->worker_gates[1].direction[kIpOverriderDirectionUp].state;
    uint64_t worker_one_down  = state->worker_gates[1].direction[kIpOverriderDirectionDown].state;

    sbuf_t *buf = createIpv4TcpPacket(60);
    tunnelNextUpstreamPayload(prev, worker_zero_line, buf);
    sbufDestroy(buf);

    require(state->worker_gates[0].direction[kIpOverriderDirectionUp].state != worker_zero_up,
            "worker 0 upstream chance did not advance its percentage gate");
    require(state->worker_gates[0].direction[kIpOverriderDirectionDown].state == worker_zero_down,
            "worker 0 upstream chance advanced the downstream percentage gate");
    require(state->worker_gates[1].direction[kIpOverriderDirectionUp].state == worker_one_up &&
                state->worker_gates[1].direction[kIpOverriderDirectionDown].state == worker_one_down,
            "worker 0 chance advanced worker 1 percentage gates");

    buf = createIpv4UdpPacket(60);
    tunnelPrevDownstreamPayload(next, worker_zero_line, buf);
    sbufDestroy(buf);

    require(state->worker_gates[0].direction[kIpOverriderDirectionDown].state != worker_zero_down,
            "worker 0 downstream chance did not advance its percentage gate");
    require(state->worker_gates[1].direction[kIpOverriderDirectionUp].state == worker_one_up &&
                state->worker_gates[1].direction[kIpOverriderDirectionDown].state == worker_one_down,
            "worker 0 downstream chance advanced worker 1 percentage gates");

    buf = createIpv4TcpPacket(60);
    testWorkerBindWID(1);
    tunnelNextUpstreamPayload(prev, worker_one_line, buf);
    testWorkerBindWID(0);
    sbufDestroy(buf);

    require(state->worker_gates[1].direction[kIpOverriderDirectionUp].state != worker_one_up,
            "worker 1 upstream chance did not advance its percentage gate");
    require(state->worker_gates[1].direction[kIpOverriderDirectionDown].state == worker_one_down,
            "worker 1 upstream chance advanced its downstream percentage gate");

    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testCleanTcpRewriteComposition(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    ipoverrider_tstate_t *state    = tunnelGetState(t);
    line_t               *line     = tunnelchainGetWorkerPacketLine(t->chain, 0);
    sbuf_t               *buf      = createIpv4TcpPacket(60);
    uint32_t              new_src  = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 10));
    uint32_t              new_dest = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 20));

    sbuf_t        *oracle    = createIpv4TcpPacket(60);
    struct ip_hdr *oracle_ip = (struct ip_hdr *) sbufGetMutablePtr(oracle);
    oracle_ip->src.addr      = new_src;
    oracle_ip->dest.addr     = new_dest;
    require(calcFullPacketChecksum(sbufGetMutablePtr(oracle), 60), "failed to compute oracle TCP checksums");

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    requirePacketAddresses(buf, new_src, new_dest, "chance=100 did not rewrite both upstream address fields");
    require(! sbufGetRecalculateChecksum(buf), "incremental rewrite modified recalculate_checksum flag");
    require(atomicLoadRelaxed(&(state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource].ov_4_rr_cursor)) == 1,
            "upstream rewrite did not advance its round-robin cursor exactly once");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "chance=100 did not forward the rewritten upstream packet");

    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(oracle), 60),
            "incrementally rewritten TCP packet mismatch with oracle");

    sbufDestroy(buf);
    sbufDestroy(oracle);
    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testCleanUdpRewriteAndZeroChecksum(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    line_t  *line     = tunnelchainGetWorkerPacketLine(t->chain, 0);
    sbuf_t  *buf      = createIpv4UdpPacket(60);
    uint32_t new_src  = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 30));
    uint32_t new_dest = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 40));

    sbuf_t        *oracle    = createIpv4UdpPacket(60);
    struct ip_hdr *oracle_ip = (struct ip_hdr *) sbufGetMutablePtr(oracle);
    oracle_ip->src.addr      = new_src;
    oracle_ip->dest.addr     = new_dest;
    require(calcFullPacketChecksum(sbufGetMutablePtr(oracle), 60), "failed to compute oracle UDP checksums");

    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);

    requirePacketAddresses(buf, new_src, new_dest, "chance=100 did not rewrite both downstream address fields");
    require(! sbufGetRecalculateChecksum(buf), "downstream UDP rewrite modified recalculate_checksum flag");
    require(forwarded_downstream == 1 && forwarded_upstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "chance=100 did not forward the rewritten downstream packet");
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(oracle), 60),
            "incrementally rewritten UDP packet mismatch with oracle");
    sbufDestroy(buf);
    sbufDestroy(oracle);

    /* Test UDP zero checksum remains zero */
    buf                  = createIpv4UdpPacket(60);
    struct udp_hdr *udph = (struct udp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    udph->chksum         = 0;
    require(calcIpv4HeaderChecksum(sbufGetMutablePtr(buf), 60), "failed to compute IP header checksum");

    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);

    requirePacketAddresses(buf, new_src, new_dest, "downstream zero-UDP rewrite failed");
    udph = (struct udp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    require(udph->chksum == 0, "zero UDP checksum was modified to non-zero");
    require(! sbufGetRecalculateChecksum(buf), "zero UDP rewrite modified recalculate_checksum flag");
    sbufDestroy(buf);

    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testExistingFullRecalculationRequestPreserved(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    line_t  *line     = tunnelchainGetWorkerPacketLine(t->chain, 0);
    sbuf_t  *buf      = createIpv4TcpPacket(60);
    sbufSetRecalculateChecksum(buf, true);
    uint32_t new_src  = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 10));
    uint32_t new_dest = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 20));

    sbuf_t *expected_intermediate = sbufCreate(512);
    sbufSetLength(expected_intermediate, 60);
    memoryCopy(sbufGetMutablePtr(expected_intermediate), sbufGetRawPtr(buf), 60);
    setIpv4AddressWithChecksumUpdate(sbufGetMutablePtr(expected_intermediate), 60, kIpv4ChecksumAddressSource, new_src);
    setIpv4AddressWithChecksumUpdate(
        sbufGetMutablePtr(expected_intermediate), 60, kIpv4ChecksumAddressDestination, new_dest);

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    require(sbufGetRecalculateChecksum(buf), "pre-existing recalculate_checksum flag was cleared");
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(expected_intermediate), 60),
            "incremental helper was not applied to pending-recalculation packet");

    /* Simulating a later full recalculation */
    require(calcFullPacketChecksum(sbufGetMutablePtr(buf), 60), "later full recalculation failed");
    sbuf_t        *oracle    = createIpv4TcpPacket(60);
    struct ip_hdr *oracle_ip = (struct ip_hdr *) sbufGetMutablePtr(oracle);
    oracle_ip->src.addr      = new_src;
    oracle_ip->dest.addr     = new_dest;
    require(calcFullPacketChecksum(sbufGetMutablePtr(oracle), 60), "oracle calc failed");
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(oracle), 60),
            "later full recalculation mismatch with oracle");

    sbufDestroy(buf);
    sbufDestroy(expected_intermediate);
    sbufDestroy(oracle);
    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testOnly120GatesEntireNodeAction(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, true, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    ipoverrider_tstate_t *state = tunnelGetState(t);
    require(state->only120, "root-level only120=true was not parsed");

    line_t *line = tunnelchainGetWorkerPacketLine(t->chain, 0);

    /* Upstream oversized (121 bytes) -> skipped */
    sbuf_t *buf = createIpv4TcpPacket(121);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1)),
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2)),
                           "only120 partially rewrote an oversized upstream packet");
    require(! sbufGetRecalculateChecksum(buf), "only120 modified checksum recalculation flag for oversized packet");
    require(atomicLoadRelaxed(&(state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource].ov_4_rr_cursor)) == 0,
            "only120 advanced a rule's round-robin cursor for an oversized packet");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "only120 did not forward the oversized upstream packet unchanged");
    sbufDestroy(buf);

    /* Upstream boundary (120 bytes) -> rewritten */
    buf = createIpv4TcpPacket(120);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(198, 51, 100, 10)),
                           PP_HTONL(LWIP_MAKEU32(198, 51, 100, 20)),
                           "only120 did not rewrite both fields at the 120-byte boundary");
    require(! sbufGetRecalculateChecksum(buf), "only120 boundary rewrite modified checksum flag");
    require(atomicLoadRelaxed(&(state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource].ov_4_rr_cursor)) == 1,
            "only120 boundary rewrite did not advance the round-robin cursor");
    sbufDestroy(buf);

    /* Downstream oversized (121 bytes) -> skipped */
    buf = createIpv4UdpPacket(121);
    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1)),
                           PP_HTONL(LWIP_MAKEU32(192, 0, 2, 2)),
                           "only120 partially rewrote an oversized downstream packet");
    require(! sbufGetRecalculateChecksum(buf),
            "only120 modified checksum recalculation flag for oversized downstream packet");
    require(forwarded_downstream == 1 && forwarded_upstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "only120 did not forward the oversized downstream packet unchanged");
    sbufDestroy(buf);

    /* Downstream boundary (120 bytes) -> rewritten */
    buf = createIpv4UdpPacket(120);
    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);

    requirePacketAddresses(buf,
                           PP_HTONL(LWIP_MAKEU32(198, 51, 100, 30)),
                           PP_HTONL(LWIP_MAKEU32(198, 51, 100, 40)),
                           "only120 did not rewrite downstream fields at the 120-byte boundary");
    require(! sbufGetRecalculateChecksum(buf), "only120 downstream boundary rewrite modified checksum flag");
    sbufDestroy(buf);

    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testUnchangedAddressHandling(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    ipoverrider_tstate_t *state       = tunnelGetState(t);
    line_t               *line        = tunnelchainGetWorkerPacketLine(t->chain, 0);
    uint32_t              target_src  = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 10));
    uint32_t              target_dest = PP_HTONL(LWIP_MAKEU32(198, 51, 100, 20));

    sbuf_t        *buf      = createIpv4TcpPacket(60);
    struct ip_hdr *ipheader = (struct ip_hdr *) sbufGetMutablePtr(buf);
    ipheader->src.addr      = target_src;
    ipheader->dest.addr     = target_dest;
    require(calcFullPacketChecksum(sbufGetMutablePtr(buf), 60), "failed to compute initial checksums");

    sbuf_t *before = sbufCreate(512);
    sbufSetLength(before, 60);
    memoryCopy(sbufGetMutablePtr(before), sbufGetRawPtr(buf), 60);

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);

    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(before), 60), "unchanged address packet was modified");
    require(! sbufGetRecalculateChecksum(buf), "unchanged address modified recalculate_checksum flag");
    require(atomicLoadRelaxed(&(state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource].ov_4_rr_cursor)) == 1,
            "unchanged source address did not advance the round-robin cursor exactly once");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "unchanged address forwarding failed");

    sbufDestroy(buf);
    sbufDestroy(before);
    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testRejectionAndMalformedPackets(void)
{
    node_t    node;
    tunnel_t *t        = createConfiguredTunnel(100, false, &node);
    tunnel_t *prev     = NULL;
    tunnel_t *next     = NULL;
    bindRecordingNeighbors(t, &prev, &next);

    line_t *line = tunnelchainGetWorkerPacketLine(t->chain, 0);

    /* 1. IPv6 packet (IPH_V = 6) - with false and true flags */
    sbuf_t *buf = sbufCreate(256);
    sbufSetLength(buf, 40);
    uint8_t *raw = sbufGetMutablePtr(buf);
    memoryZero(raw, 40);
    raw[0] = 0x60; /* IPv6 version */
    uint8_t before6[40];
    memoryCopy(before6, raw, 40);

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), before6, 40), "IPv6 packet was modified");
    require(! sbufGetRecalculateChecksum(buf), "IPv6 packet modified checksum flag");
    require(forwarded_upstream == 1 && forwarded_downstream == 0, "IPv6 packet forwarding failed");
    sbufDestroy(buf);

    buf = sbufCreate(256);
    sbufSetLength(buf, 40);
    raw = sbufGetMutablePtr(buf);
    memoryZero(raw, 40);
    raw[0] = 0x60;
    sbufSetRecalculateChecksum(buf, true);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), before6, 40), "IPv6 packet was modified");
    require(sbufGetRecalculateChecksum(buf), "pre-existing true flag cleared on IPv6 packet");
    sbufDestroy(buf);

    /* 2. Truncated IPv4 header (length < 20) - with false and true flags */
    buf = sbufCreate(256);
    sbufSetLength(buf, 10);
    raw = sbufGetMutablePtr(buf);
    memoryZero(raw, 10);
    uint8_t before_trunc[10];
    memoryCopy(before_trunc, raw, 10);

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), before_trunc, 10), "truncated packet was modified");
    require(! sbufGetRecalculateChecksum(buf), "truncated packet modified checksum flag");
    require(forwarded_upstream == 1 && forwarded_downstream == 0, "truncated packet forwarding failed");
    sbufDestroy(buf);

    buf = sbufCreate(256);
    sbufSetLength(buf, 10);
    raw = sbufGetMutablePtr(buf);
    memoryZero(raw, 10);
    sbufSetRecalculateChecksum(buf, true);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), before_trunc, 10), "truncated packet was modified");
    require(sbufGetRecalculateChecksum(buf), "pre-existing true flag cleared on truncated packet");
    sbufDestroy(buf);

    /* 3. Malformed TCP header (data offset = 4 < 5) */
    buf                  = createIpv4TcpPacket(60);
    struct tcp_hdr *tcph = (struct tcp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    TCPH_HDRLEN_FLAGS_SET(tcph, 4, TCP_ACK); /* short data offset */
    sbuf_t *before_tcp = sbufCreate(512);
    sbufSetLength(before_tcp, 60);
    memoryCopy(sbufGetMutablePtr(before_tcp), sbufGetRawPtr(buf), 60);

    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(before_tcp), 60), "malformed TCP packet was modified");
    require(! sbufGetRecalculateChecksum(buf), "malformed TCP packet modified checksum flag");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "malformed TCP packet was not forwarded upstream exactly once");
    sbufDestroy(buf);

    buf  = createIpv4TcpPacket(60);
    tcph = (struct tcp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    TCPH_HDRLEN_FLAGS_SET(tcph, 4, TCP_ACK);
    sbufSetRecalculateChecksum(buf, true);
    resetForwardingRecord();
    tunnelNextUpstreamPayload(prev, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(before_tcp), 60), "malformed TCP packet was modified");
    require(sbufGetRecalculateChecksum(buf), "pre-existing true flag cleared on malformed TCP packet");
    require(forwarded_upstream == 1 && forwarded_downstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "malformed TCP packet with a pending checksum request was not forwarded upstream exactly once");
    sbufDestroy(buf);
    sbufDestroy(before_tcp);

    /* 4. Malformed UDP header (udp_len = 4 < UDP_HLEN) */
    buf                  = createIpv4UdpPacket(60);
    struct udp_hdr *udph = (struct udp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    udph->len            = lwip_htons(4); /* < UDP_HLEN */
    sbuf_t *before_udp   = sbufCreate(512);
    sbufSetLength(before_udp, 60);
    memoryCopy(sbufGetMutablePtr(before_udp), sbufGetRawPtr(buf), 60);

    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(before_udp), 60), "malformed UDP packet was modified");
    require(! sbufGetRecalculateChecksum(buf), "malformed UDP packet modified checksum flag");
    require(forwarded_downstream == 1 && forwarded_upstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "malformed UDP packet was not forwarded downstream exactly once");
    sbufDestroy(buf);

    buf       = createIpv4UdpPacket(60);
    udph      = (struct udp_hdr *) (sbufGetMutablePtr(buf) + sizeof(struct ip_hdr));
    udph->len = lwip_htons(4);
    sbufSetRecalculateChecksum(buf, true);
    resetForwardingRecord();
    tunnelPrevDownstreamPayload(next, line, buf);
    require(memoryEqual(sbufGetRawPtr(buf), sbufGetRawPtr(before_udp), 60), "malformed UDP packet was modified");
    require(sbufGetRecalculateChecksum(buf), "pre-existing true flag cleared on malformed UDP packet");
    require(forwarded_downstream == 1 && forwarded_upstream == 0 && forwarded_line == line && forwarded_buffer == buf,
            "malformed UDP packet with a pending checksum request was not forwarded downstream exactly once");
    sbufDestroy(buf);
    sbufDestroy(before_udp);

    twfChainDestroy(tunnelGetChain(t));
    ipoverriderDestroy(t, wwLifecycleProcessShutdown());
    tunnelDestroy(next);
    tunnelDestroy(prev);
    cJSON_Delete(node.node_settings_json);
}

static void testLegacySettingsRejected(void)
{
    const char *const cases[] = {
        "{\"direction\":\"up\",\"mode\":\"source-ip\",\"ipv4\":\"192.0.2.1\"}",
        "{\"direction\":\"up\",\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.1\"}}}",
        "{\"mode\":\"source-ip\",\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.1\"}}}",
        "{\"ipv4\":\"192.0.2.2\",\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.1\"}}}",
        "{\"ipv6\":\"2001:db8::1\",\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.1\"}}}",
    };

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i]);
        cJSON *settings = cJSON_Parse(cases[i]);
        require(settings != NULL, "parse legacy constructor fixture");
        node_t node = {.node_settings_json = settings};
        require(ipoverriderCreate(&node) == NULL, "legacy settings should be rejected");
        cJSON_Delete(settings);
    }
}

static void testIpv6LiteralSettings(void)
{
    const struct
    {
        const char *address;
        bool        accepted;
    } cases[] = {{"127.0.0.1", false}, {"2001:db8:::1", false}, {"2001:db8::1", true}};
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        testCaseSet(cases[i].address);
        char json[256];
        snprintf(json, sizeof(json), "{\"up\":{\"source-ip\":{\"ipv6\":\"%s\"}}}", cases[i].address);
        cJSON *settings = cJSON_Parse(json);
        require(settings != NULL, "parse IPv6 constructor fixture");
        node_t    node = {.node_settings_json = settings};
        tunnel_t *t    = ipoverriderCreate(&node);
        require((t != NULL) == cases[i].accepted, "IPv6 setting accepted malformed or wrong-family address");
        if (t != NULL)
        {
            const ipoverrider_tstate_t *state = tunnelGetState(t);
            const ipoverrider_rule_t   *rule  = &state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource];
            struct in6_addr             expected;
            require(inet_pton(AF_INET6, cases[i].address, &expected) == 1, "parse expected IPv6 bytes");
            require(rule->support6 && memoryEqual(&rule->ov_6, &expected, sizeof(expected)),
                    "valid IPv6 literal was not stored exactly");
            ipoverriderDestroy(t, wwLifecycleStartupRollback());
        }
        cJSON_Delete(settings);
    }

    testCaseSet("IpOverrider retains IPv4 precedence when both address keys are present");
    cJSON    *settings = cJSON_Parse("{\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.1\",\"ipv6\":\"2001:db8:::1\"}}}");
    node_t    node     = {.node_settings_json = settings};
    tunnel_t *t        = ipoverriderCreate(&node);
    require(t != NULL, "IPv6 validation changed IPv4 key precedence");
    const ipoverrider_tstate_t *state = tunnelGetState(t);
    const ipoverrider_rule_t   *rule  = &state->rules[kIpOverriderDirectionUp][kIpOverriderModeSource];
    require(rule->support4 && ! rule->support6 && rule->ov_4 == PP_HTONL(LWIP_MAKEU32(192, 0, 2, 1)),
            "both address keys did not retain the IPv4 rule");
    ipoverriderDestroy(t, wwLifecycleStartupRollback());
    cJSON_Delete(settings);
}

int main(void)
{
    testCaseSet("ipoverrider_node_gate_test");
    initWLibc();
    twf_packet_workers_t env;
    twfPacketWorkersSetup(&env);

    require(globalstateInitializeSecureRandom(), "the operating-system random source is unavailable");
    require(frandGlobalInit(), "fast random initialization failed");
    frandInit();

    checkSumInit();
    testLegacySettingsRejected();
    testIpv6LiteralSettings();
    testPacketLifecycle();
    testChanceZeroSkipsEntireNodeAction();
    testChanceGateStateIsIndependentPerWorkerAndDirection();
    testCleanTcpRewriteComposition();
    testCleanUdpRewriteAndZeroChecksum();
    testExistingFullRecalculationRequestPreserved();
    testOnly120GatesEntireNodeAction();
    testUnchangedAddressHandling();
    testRejectionAndMalformedPackets();

    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    twfPacketWorkersTeardown(&env);
    return 0;
}
