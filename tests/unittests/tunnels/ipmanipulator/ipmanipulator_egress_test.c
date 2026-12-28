/*
 * Covers: ipmanipulator egress.
 * Cases: testAddressTranslationAcrossEndpoints, testPendingRequestsAndDuplicateDirections,
 * testEgressOrderAndDownstreamRoundTrip, testDownstreamResumeAfterSmuggleFinDoesNotRepeatRestoration,
 * testAlreadyMappedEgressUnwraps, testTuplePreservingHelperEgress, testPortghostSegmentation,
 * testTrailerBoundaryAndExactFitGrowth; the driver lists the remaining cases
 * CTest: waterwall.ipmanipulator_egress_unit
 * Organization: Translation, segmentation and restoration use the same packet builder and endpoint
 * capture oracle. Separate sources cover delayed ECH/SNI and SmuggleFin state machines.
 */
#include "IpManipulator/interface.h"
#include "IpManipulator/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"
#include "tricks/portghost/trick.h"
#include "tricks/protoswap/trick.h"
#include "tricks/sniblender/trick.h"
#include "tricks/tcpbitchange/trick.h"
#include "wchecksum.h"

/*
 * Fake worker table for the stubbed GSTATE below. Without it the identity
 * predicates correctly report "not an event worker" and the checked
 * current-worker accessors reject this test.
 */
static test_worker_registry_t g_test_worker_registry;

enum
{
    kCapturedPackets = 32,
    /* Mirrors the low-RAM profile where the small and large pools are both 4096 bytes. */
    kTestSmallBuffer = 256,
    kTestLargeBuffer = 256
};

typedef struct test_env_s
{
    master_pool_t *large_master;
    master_pool_t *small_master;
    master_pool_t *medium_master;
    master_pool_t *splice_master;
    buffer_pool_t *buffer_pool;
    buffer_pool_t *buffer_pools[1];
    line_t        *line;
    uint16_t       original_mtu;
} test_env_t;

static sbuf_t   *captured[kCapturedPackets];
static uint32_t  captured_count;
static tunnel_t *init_targets[3];
static uint32_t  init_counts[3];

sbuf_t *tlsclientTunnelGenerateClientHello(tunnel_t *instance, line_t *caller_line, const uint8_t *hostname,
                                           uint32_t hostname_length);


sbuf_t *tlsclientTunnelGenerateClientHello(tunnel_t *instance, line_t *caller_line, const uint8_t *hostname,
                                           uint32_t hostname_length)
{
    discard instance;
    discard caller_line;
    discard hostname;
    discard hostname_length;
    return NULL;
}

static tunnel_t *createPacketTransform(void)
{
    tunnel_t *t = packettunnelCreate(NULL, sizeof(ipmanipulator_tstate_t), 0);
    require(t != NULL, "failed to allocate test tunnel");

    t->fnPayloadU                                       = ipmanipulatorUpstreamPayload;
    t->fnPayloadD                                       = ipmanipulatorDownstreamPayload;
    t->fnInitU                                          = ipmanipulatorUpstreamInit;
    ((ipmanipulator_tstate_t *) tunnelGetState(t))->mtu = 1500;

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    state->trick_proto_swap_tcp_number = -1;
    state->trick_proto_swap_udp_number = -1;
    return t;
}

static tunnel_t *createTestTunnel(test_env_t *env, TunnelFlowRoutinePayload receive)
{
    tunnel_t *t    = createPacketTransform();
    tunnel_t *prev = tunnelCreate(NULL, 0, 0);
    tunnel_t *next = tunnelCreate(NULL, 0, 0);
    require(prev != NULL && next != NULL, "test endpoint creation failed");
    prev->fnPayloadD = next->fnPayloadU = receive;
    tunnelBind(prev, t);
    tunnelBind(t, next);
    tunnel_t       *path[] = {prev, t, next};
    tunnel_chain_t *chain  = twfChainCreate(path, ARRAY_SIZE(path), true);
    env->line              = tunnelchainGetWorkerPacketLine(chain, 0);
    return t;
}

static void destroyTestTunnel(tunnel_t *t)
{
    require(captured_count == 0, "test retained a packet during chain teardown");
    twfChainDestroy(t->chain);
    tunnelDestroy(t->prev);
    tunnelDestroy(t->next);
    tunnelDestroy(t);
}

static void envSetup(test_env_t *env)
{
    memoryZero(env, sizeof(*env));
    env->large_master    = masterpoolCreateWithCapacity(64);
    env->small_master    = masterpoolCreateWithCapacity(64);
    env->medium_master   = masterpoolCreateWithCapacity(64);
    env->splice_master   = masterpoolCreateWithCapacity(64);
    env->buffer_pool     = bufferpoolCreate(env->large_master,
                                        env->medium_master,
                                        env->small_master,
                                        64,
                                        kTestLargeBuffer,
                                        MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                        kTestSmallBuffer,
                                        min((uint32_t) (kTestLargeBuffer), (uint32_t) SPLICE_PAYLOAD_LIMIT),
                                        kTestLargeBuffer);
    env->buffer_pools[0] = env->buffer_pool;

    GSTATE.shortcut_buffer_pools          = env->buffer_pools;
    GSTATE.masterpool_buffer_pools_large  = env->large_master;
    GSTATE.masterpool_buffer_pools_small  = env->small_master;
    GSTATE.masterpool_buffer_pools_medium = env->medium_master;

    GSTATE.workers_count = 1;
    testWorkerRegistryInstallForDispatch(&g_test_worker_registry);
    env->original_mtu = CORE_DEFAULT_MTU;
    CORE_DEFAULT_MTU  = 1500;
    testWorkerBindWID(0);

}

static void recycleCaptured(test_env_t *env)
{
    for (uint32_t i = 0; i < captured_count; ++i)
    {
        if (captured[i] != NULL)
        {
            lineReuseBuffer(env->line, captured[i]);
            captured[i] = NULL;
        }
    }
    captured_count = 0;
}

static void envTeardown(test_env_t *env)
{
    recycleCaptured(env);

    GSTATE.shortcut_buffer_pools          = NULL;
    GSTATE.masterpool_buffer_pools_large  = NULL;
    GSTATE.masterpool_buffer_pools_small  = NULL;
    GSTATE.masterpool_buffer_pools_medium = NULL;

    GSTATE.workers_count = 0;
    testWorkerRegistryRestore(&g_test_worker_registry);
    CORE_DEFAULT_MTU = env->original_mtu;

    bufferpoolDestroy(env->buffer_pool);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
}

static void captureBuffer(sbuf_t *buf)
{
    require(captured_count < kCapturedPackets, "captured packet array overflow");
    captured[captured_count++] = buf;
}

static input_result_t capturePacket(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    captureBuffer(inputTake(input));
    return kInputReady;
}

static input_result_t captureFirstThenBypass(tunnel_t *t, line_t *l, input_t *input)
{
    captureBuffer(inputTake(input));
    tunnelBypassLine(t->prev != NULL ? t->prev : t->next, l);
    return kInputReady;
}

static sbuf_t *makeTcpPacket(test_env_t *env, uint16_t packet_len)
{
    require(packet_len >= sizeof(struct ip_hdr) + sizeof(struct tcp_hdr), "TCP test packet is too small");

    sbuf_t *buf = bufferpoolGetLargeBuffer(env->buffer_pool);
    buf         = sbufReserveSpace(buf, packet_len);
    sbufSetLength(buf, packet_len);

    uint8_t *packet = sbufGetMutablePtr(buf);
    memoryZero(packet, packet_len);

    struct ip_hdr *ip = (struct ip_hdr *) packet;
    IPH_VHL_SET(ip, 4, sizeof(struct ip_hdr) / 4U);
    IPH_LEN_SET(ip, lwip_htons(packet_len));
    IPH_ID_SET(ip, lwip_htons(0x1234));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, IPPROTO_TCP);
    ip->src.addr  = PP_HTONL(LWIP_MAKEU32(10, 0, 0, 1));
    ip->dest.addr = PP_HTONL(LWIP_MAKEU32(10, 0, 0, 2));

    struct tcp_hdr *tcp = (struct tcp_hdr *) (packet + sizeof(struct ip_hdr));
    tcp->src            = lwip_htons(12345);
    tcp->dest           = lwip_htons(443);
    tcp->seqno          = lwip_htonl(1000);
    tcp->ackno          = lwip_htonl(2000);
    TCPH_HDRLEN_FLAGS_SET(tcp, sizeof(struct tcp_hdr) / 4U, TCP_ACK | TCP_PSH);
    tcp->wnd = lwip_htons(64240);

    uint32_t payload_offset = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr);
    for (uint32_t i = payload_offset; i < packet_len; ++i)
    {
        packet[i] = (uint8_t) (i * 17U + 3U);
    }

    require(calcFullPacketChecksum(packet, packet_len), "failed to checksum TCP test packet");
    return buf;
}

static void setTcpFlags(sbuf_t *buf, uint8_t flags)
{
    struct ip_hdr  *ip          = (struct ip_hdr *) sbufGetMutablePtr(buf);
    struct tcp_hdr *tcp         = (struct tcp_hdr *) (sbufGetMutablePtr(buf) + IPH_HL_BYTES(ip));
    uint16_t        header_word = lwip_ntohs(tcp->_hdrlen_rsvd_flags);

    tcp->_hdrlen_rsvd_flags = lwip_htons((uint16_t) ((header_word & 0xFF00U) | flags));
    require(calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)), "failed to checksum TCP flags fixture");
}

static uint8_t getTcpFlags(const struct tcp_hdr *tcp)
{
    return (uint8_t) (lwip_ntohs(tcp->_hdrlen_rsvd_flags) & 0x00FFU);
}

static sbuf_t *makeUdpPacket(test_env_t *env, uint16_t packet_len)
{
    require(packet_len >= sizeof(struct ip_hdr) + sizeof(struct udp_hdr), "UDP test packet is too small");

    sbuf_t *buf = bufferpoolGetLargeBuffer(env->buffer_pool);
    buf         = sbufReserveSpace(buf, packet_len);
    sbufSetLength(buf, packet_len);

    uint8_t *packet = sbufGetMutablePtr(buf);
    memoryZero(packet, packet_len);

    struct ip_hdr *ip = (struct ip_hdr *) packet;
    IPH_VHL_SET(ip, 4, sizeof(struct ip_hdr) / 4U);
    IPH_LEN_SET(ip, lwip_htons(packet_len));
    IPH_ID_SET(ip, lwip_htons(0x4321));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, IPPROTO_UDP);
    ip->src.addr  = PP_HTONL(LWIP_MAKEU32(10, 0, 0, 1));
    ip->dest.addr = PP_HTONL(LWIP_MAKEU32(10, 0, 0, 2));

    struct udp_hdr *udp = (struct udp_hdr *) (packet + sizeof(struct ip_hdr));
    udp->src            = lwip_htons(12345);
    udp->dest           = lwip_htons(443);
    udp->len            = lwip_htons((uint16_t) (packet_len - sizeof(struct ip_hdr)));

    for (uint32_t i = sizeof(struct ip_hdr) + sizeof(struct udp_hdr); i < packet_len; ++i)
    {
        packet[i] = (uint8_t) (i * 11U + 7U);
    }

    require(calcFullPacketChecksum(packet, packet_len), "failed to checksum UDP test packet");
    return buf;
}

static void requireValidIpv4HeaderChecksum(const sbuf_t *buf)
{
    sbuf_t *copy = sbufDuplicate(buf);
    require(copy != NULL, "failed to duplicate packet for IPv4 checksum verification");

    const struct ip_hdr *original = (const struct ip_hdr *) sbufGetRawPtr(buf);
    require(calcIpv4HeaderChecksum(sbufGetMutablePtr(copy), sbufGetLength(copy)),
            "failed to recalculate IPv4 header checksum");
    const struct ip_hdr *recalculated = (const struct ip_hdr *) sbufGetRawPtr(copy);
    require(IPH_CHKSUM(original) == IPH_CHKSUM(recalculated), "IPv4 header checksum is invalid");
    sbufDestroy(copy);
}

static void requireTcpChecksumMatchesRealProtocol(const sbuf_t *buf)
{
    const uint8_t        *packet = sbufGetRawPtr(buf);
    const struct ip_hdr  *ip     = (const struct ip_hdr *) packet;
    const struct tcp_hdr *tcp    = (const struct tcp_hdr *) (packet + IPH_HL_BYTES(ip));
    uint16_t              actual = tcp->chksum;

    sbuf_t *copy = sbufDuplicate(buf);
    require(copy != NULL, "failed to duplicate packet for TCP checksum verification");
    struct ip_hdr *copy_ip = (struct ip_hdr *) sbufGetMutablePtr(copy);
    if (IPH_PROTO(copy_ip) != IPPROTO_TCP)
    {
        copy_ip->src.addr = copy_ip->dest.addr = 0;
    }
    IPH_PROTO_SET(copy_ip, IPPROTO_TCP);
    require(calcFullPacketChecksum(sbufGetMutablePtr(copy), sbufGetLength(copy)),
            "failed to calculate real-protocol TCP checksum");
    struct tcp_hdr *copy_tcp = (struct tcp_hdr *) (sbufGetMutablePtr(copy) + IPH_HL_BYTES(copy_ip));
    require(actual == copy_tcp->chksum, "TCP checksum was not calculated under the real protocol");
    sbufDestroy(copy);
}

static input_result_t finalizeAndCapture(tunnel_t *t, line_t *l, input_t *input)
{
    discard t;
    discard l;
    sbuf_t *buf = inputTake(input);
    require(packettunnelConsumeChecksumRequest(buf), "packet writer rejected fixture");
    captureBuffer(buf);
    return kInputReady;
}

#ifdef TEST_PROTOSWAP_IPOVERRIDER
/* Use the public node interface without importing another tunnel's structure.h. */
node_t nodeIpOverriderGet(void);

static void testAddressTranslationAcrossEndpoints(test_env_t *env)
{
    tunnel_t                output1 = {.fnPayloadU = finalizeAndCapture};
    tunnel_t                output2 = {.fnPayloadU = finalizeAndCapture};
    tunnel_t               *encoder = createPacketTransform();
    tunnel_t               *decoder = createPacketTransform();
    ipmanipulator_tstate_t *enc     = tunnelGetState(encoder);
    ipmanipulator_tstate_t *dec     = tunnelGetState(decoder);
    enc->trick_proto_swap = dec->trick_proto_swap = true;
    enc->trick_proto_swap_tcp_number = dec->trick_proto_swap_tcp_number = 50;
    node_t first              = nodeIpOverriderGet();
    node_t second             = nodeIpOverriderGet();
    first.node_settings_json  = cJSON_Parse("{\"up\":{\"source-ip\":{\"ipv4\":\"192.0.2.10\"},"
                                            "\"dest-ip\":{\"ipv4\":\"198.51.100.20\"}}}");
    second.node_settings_json = cJSON_Parse("{\"up\":{\"source-ip\":{\"ipv4\":\"203.0.113.30\"},"
                                            "\"dest-ip\":{\"ipv4\":\"192.0.2.10\"}}}");
    tunnel_t *rewrite1        = first.createHandle(&first);
    tunnel_t *rewrite2        = second.createHandle(&second);
    require(rewrite1 != NULL && rewrite2 != NULL, "failed to create address rewriters");
    tunnelBind(encoder, rewrite1);
    tunnelBind(rewrite1, &output1);
    tunnelBind(rewrite2, decoder);
    tunnelBind(decoder, &output2);
    tunnel_t *sender_path[]   = {encoder, rewrite1, &output1};
    tunnel_t *receiver_path[] = {rewrite2, decoder, &output2};
    env->line = tunnelchainGetWorkerPacketLine(twfChainCreate(sender_path, ARRAY_SIZE(sender_path), true), 0);
    line_t *receiver =
        tunnelchainGetWorkerPacketLine(twfChainCreate(receiver_path, ARRAY_SIZE(receiver_path), true), 0);
    tunnelUpstreamPayload(encoder, env->line, makeTcpPacket(env, 97));
    require(captured_count == 1, "encoder did not emit one packet");
    const struct ip_hdr *wire_ip = (const struct ip_hdr *) sbufGetRawPtr(captured[0]);
    require(IPH_PROTO(wire_ip) == 50 && wire_ip->src.addr == PP_HTONL(0xc000020a) &&
                wire_ip->dest.addr == PP_HTONL(0xc6336414),
            "first endpoint wire fields differ");
    /* Only bytes cross the wire; receiver metadata starts independently empty. */
    sbuf_t *wire = sbufDuplicate(captured[0]);
    recycleCaptured(env);
    tunnelUpstreamPayload(rewrite2, receiver, wire);
    require(captured_count == 1, "decoder did not emit one packet");
    const struct ip_hdr *native = (const struct ip_hdr *) sbufGetRawPtr(captured[0]);
    require(IPH_PROTO(native) == IPPROTO_TCP && native->src.addr == PP_HTONL(0xcb00711e) &&
                native->dest.addr == PP_HTONL(0xc000020a),
            "second endpoint native fields differ");
    requireTcpChecksumMatchesRealProtocol(captured[0]);
    require(! sbufGetRecalculateChecksum(captured[0]), "receiver leaked checksum metadata");
    recycleCaptured(env);
    twfChainDestroy(encoder->chain);
    twfChainDestroy(decoder->chain);
    rewrite1->onDestroy(rewrite1, wwLifecycleStartupRollback());
    rewrite2->onDestroy(rewrite2, wwLifecycleStartupRollback());
    cJSON_Delete(first.node_settings_json);
    cJSON_Delete(second.node_settings_json);
    memoryFree(first.type);
    memoryFree(second.type);
    tunnelDestroy(encoder);
    tunnelDestroy(decoder);
}

#endif

static test_env_t *duplicate_reentry_env;
static tunnel_t   *duplicate_reentry_tunnel;
static sbuf_t     *duplicate_source_probe;
static bool        duplicate_reentry_done;
static bool        duplicate_request_snapshots[4];

static input_result_t captureWithDuplicateReentry(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(captured_count < ARRAY_SIZE(duplicate_request_snapshots), "duplicate reentry capture overflow");
    duplicate_request_snapshots[captured_count] = sbufGetRecalculateChecksum(buf);
    require(packettunnelConsumeChecksumRequest(buf), "duplicate checksum repair failed");
    captureBuffer(buf);
    if (! duplicate_reentry_done)
    {
        duplicate_reentry_done = true;
        require(sbufGetRecalculateChecksum(duplicate_source_probe), "consuming a clone changed its original request");
        sbuf_t *nested = makeTcpPacket(duplicate_reentry_env, 61);
        if (t == duplicate_reentry_tunnel->next)
            tunnelNextUpstreamPayload(duplicate_reentry_tunnel->prev, l, nested);
        else
            tunnelPrevDownstreamPayload(duplicate_reentry_tunnel->next, l, nested);
        require(sbufGetRecalculateChecksum(duplicate_source_probe),
                "nested delivery changed the retained original request");
    }
    return kInputReady;
}

static void testDuplicateRequestsSurviveReentry(test_env_t *env)
{
    tunnel_t               *t           = createTestTunnel(env, captureWithDuplicateReentry);
    ipmanipulator_tstate_t *state       = tunnelGetState(t);
    state->trick_packet_duplicate       = true;
    state->trick_packet_duplicate_count = 1;
    duplicate_reentry_env               = env;
    duplicate_reentry_tunnel            = t;
    for (unsigned down = 0; down < 2; ++down)
    {
        duplicate_source_probe = makeTcpPacket(env, 97);
        sbufGetMutablePtr(duplicate_source_probe)[96] ^= 1;
        sbufSetRecalculateChecksum(duplicate_source_probe, true);
        duplicate_reentry_done = false;
        if (down)
            tunnelPrevDownstreamPayload(t->next, env->line, duplicate_source_probe);
        else
            tunnelNextUpstreamPayload(t->prev, env->line, duplicate_source_probe);
        duplicate_source_probe = NULL;
        require(captured_count == 4 && duplicate_request_snapshots[0] && ! duplicate_request_snapshots[1] &&
                    ! duplicate_request_snapshots[2] && duplicate_request_snapshots[3],
                "nested duplicate requests were shared or lost");
        for (unsigned i = 0; i < captured_count; ++i)
        {
            require(! sbufGetRecalculateChecksum(captured[i]), "duplicate writer left a request pending");
            requireTcpChecksumMatchesRealProtocol(captured[i]);
        }
        recycleCaptured(env);
    }
    duplicate_reentry_tunnel = NULL;
    duplicate_reentry_env    = NULL;
    destroyTestTunnel(t);
}

static void testPendingRequestsAndDuplicateDirections(test_env_t *env)
{
    tunnel_t               *t           = createTestTunnel(env, finalizeAndCapture);
    ipmanipulator_tstate_t *state       = tunnelGetState(t);
    state->trick_proto_swap             = true;
    state->trick_packet_duplicate       = true;
    state->trick_packet_duplicate_count = 1;
    for (unsigned udp = 0; udp < 2; ++udp)
        for (unsigned down = 0; down < 2; ++down)
            for (unsigned mapped = 0; mapped < 2; ++mapped)
                for (unsigned pending = 0; pending < 2; ++pending)
                {
                    state->trick_proto_swap_tcp_number = udp ? -1 : 1;
                    state->trick_proto_swap_udp_number = udp ? 1 : -1;
                    sbuf_t *buf                        = udp ? makeUdpPacket(env, 97) : makeTcpPacket(env, 97);
                    if (mapped)
                        require(protoswapApply(t, env->line, buf), "mapped egress fixture failed");
                    if (pending)
                        sbufGetMutablePtr(buf)[96] ^= 1;
                    sbufSetRecalculateChecksum(buf, pending != 0);
                    if (down)
                        tunnelPrevDownstreamPayload(t->next, env->line, buf);
                    else
                        tunnelNextUpstreamPayload(t->prev, env->line, buf);
                    require(captured_count == 2, "egress duplication lost a packet");
                    require(! sbufGetRecalculateChecksum(captured[0]), "egress leaked consumed request");
                    require(memoryEqual(sbufGetRawPtr(captured[0]), sbufGetRawPtr(captured[1]), 97),
                            "duplicate restored stale request under mapped ICMP protocol");
                    for (unsigned i = 0; i < captured_count; ++i)
                    {
                        const struct ip_hdr *ip = (const struct ip_hdr *) sbufGetRawPtr(captured[i]);
                        require(IPH_PROTO(ip) == (mapped ? (udp ? IPPROTO_UDP : IPPROTO_TCP) : 1),
                                "egress did not transition exactly once");
                        sbuf_t        *oracle    = sbufDuplicate(captured[i]);
                        struct ip_hdr *oracle_ip = (struct ip_hdr *) sbufGetMutablePtr(oracle);
                        IPH_PROTO_SET(oracle_ip, udp ? IPPROTO_UDP : IPPROTO_TCP);
                        if (! mapped)
                            oracle_ip->src.addr = oracle_ip->dest.addr = 0;
                        require(calcFullPacketChecksum(sbufGetMutablePtr(oracle), sbufGetLength(oracle)),
                                "egress oracle failed");
                        uint32_t field = 20 + (udp ? 6 : 16);
                        require(
                            memoryEqual(sbufGetMutablePtr(oracle) + field, sbufGetMutablePtr(captured[i]) + field, 2),
                            "egress checksum used incorrect representation");
                        sbufDestroy(oracle);
                    }
                    recycleCaptured(env);
                    sbuf_t        *unrelated = makeTcpPacket(env, 61);
                    struct ip_hdr *ip        = (struct ip_hdr *) sbufGetMutablePtr(unrelated);
                    IPH_PROTO_SET(ip, 99);
                    require(calcIpv4HeaderChecksum(sbufGetMutablePtr(unrelated), sbufGetLength(unrelated)),
                            "unrelated header failed");
                    tunnelNextUpstreamPayload(t->prev, env->line, unrelated);
                    require(captured_count == 2 && ! sbufGetRecalculateChecksum(captured[0]),
                            "request leaked into unrelated packet");
                    recycleCaptured(env);
                }
    /* Oversized downstream native TCP is shaped before encoding, then duplicated. */
    state->trick_proto_swap_tcp_number = 1;
    state->trick_proto_swap_udp_number = -1;
    uint16_t saved_mtu                 = state->mtu;
    state->mtu                         = 80;
    tunnelPrevDownstreamPayload(t->next, env->line, makeTcpPacket(env, 137));
    require(captured_count == 6, "downstream encoding skipped segmentation or duplication");
    for (unsigned i = 0; i < captured_count; ++i)
    {
        requireTcpChecksumMatchesRealProtocol(captured[i]);
        require(sbufGetLength(captured[i]) <= state->mtu, "encoded downstream segment exceeded MTU");
    }
    recycleCaptured(env);
    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testEgressOrderAndDownstreamRoundTrip(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    state->trick_source_port_ghost     = true;
    state->trick_dest_port_ghost       = true;
    state->trick_proto_swap            = true;
    state->trick_proto_swap_tcp_number = 143;

    sbuf_t  *buf          = makeTcpPacket(env, 96);
    uint32_t original_len = sbufGetLength(buf);
    uint8_t  original_payload[56];
    memoryCopy(original_payload,
               (const uint8_t *) sbufGetRawPtr(buf) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
               sizeof(original_payload));

    sbufSetRecalculateChecksum(buf, true);
    ipmanipulatorEmitUpstream(t, env->line, buf, tunnelNextUpstreamPayload);

    require(captured_count == 1, "egress did not forward exactly one packet");
    sbuf_t              *wire    = captured[0];
    const struct ip_hdr *wire_ip = (const struct ip_hdr *) sbufGetRawPtr(wire);
    require(IPH_PROTO(wire_ip) == 143, "egress did not apply protocol swap last");
    require(sbufGetLength(wire) == original_len + 4U, "portghost trailer was not applied exactly once");
    require(! sbufGetRecalculateChecksum(captured[0]), "swapped packet left a device checksum request pending");
    requireValidIpv4HeaderChecksum(wire);
    requireTcpChecksumMatchesRealProtocol(wire);

    captured[0]    = NULL;
    captured_count = 0;
    tunnelPrevDownstreamPayload(t->next, env->line, wire);

    require(captured_count == 1, "downstream round trip did not forward exactly one packet");
    sbuf_t               *restored    = captured[0];
    const struct ip_hdr  *restored_ip = (const struct ip_hdr *) sbufGetRawPtr(restored);
    const struct tcp_hdr *restored_tcp =
        (const struct tcp_hdr *) ((const uint8_t *) sbufGetRawPtr(restored) + sizeof(struct ip_hdr));

    require(IPH_PROTO(restored_ip) == IPPROTO_TCP, "downstream did not restore TCP before parsing");
    require(sbufGetLength(restored) == original_len, "downstream did not remove the portghost trailer");
    require(lwip_ntohs(restored_tcp->src) == 12345 && lwip_ntohs(restored_tcp->dest) == 443,
            "downstream did not restore the original TCP tuple");
    require(memoryEqual((const uint8_t *) sbufGetRawPtr(restored) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
                        original_payload,
                        sizeof(original_payload)),
            "egress/downstream round trip changed the TCP payload");
    require(sbufGetRecalculateChecksum(captured[0]), "portghost restore did not request checksum recalculation");
    require(packettunnelConsumeChecksumRequest(restored), "restored packet could not be checksummed as TCP");

    recycleCaptured(env);
    destroyTestTunnel(t);
}

static void testDownstreamResumeAfterSmuggleFinDoesNotRepeatRestoration(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    state->trick_source_port_ghost     = true;
    state->trick_dest_port_ghost       = true;
    state->trick_proto_swap            = true;
    state->trick_proto_swap_tcp_number = 143;

    sbuf_t  *buf          = makeTcpPacket(env, 96);
    uint32_t original_len = sbufGetLength(buf);
    uint8_t  original_payload[56];
    memoryCopy(original_payload,
               (const uint8_t *) sbufGetRawPtr(buf) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
               sizeof(original_payload));

    sbufSetRecalculateChecksum(buf, true);
    ipmanipulatorEmitUpstream(t, env->line, buf, tunnelNextUpstreamPayload);
    require(captured_count == 1, "resume-stage fixture did not create one wire packet");

    sbuf_t *post_restore = captured[0];
    captured[0]          = NULL;
    captured_count       = 0;

    protoswaptrickDownstreamPayload(t, env->line, post_restore);
    require(portghosttrickRestore(t, env->line, &post_restore),
            "resume-stage fixture could not restore the portghost trailer");
    require(post_restore != NULL, "resume-stage fixture consumed a valid restored packet");
    ipmanipulatorDownstreamPayloadAfterSmuggleFin(t, env->line, post_restore);

    require(captured_count == 1, "post-smuggle-fin resume did not forward exactly one packet");

    sbuf_t               *restored    = captured[0];
    const struct ip_hdr  *restored_ip = (const struct ip_hdr *) sbufGetRawPtr(restored);
    const struct tcp_hdr *restored_tcp =
        (const struct tcp_hdr *) ((const uint8_t *) sbufGetRawPtr(restored) + sizeof(struct ip_hdr));

    require(IPH_PROTO(restored_ip) == IPPROTO_TCP, "post-smuggle-fin resume changed restored TCP protocol");
    require(sbufGetLength(restored) == original_len,
            "post-smuggle-fin resume removed or retained the portghost trailer twice");
    require(lwip_ntohs(restored_tcp->src) == 12345 && lwip_ntohs(restored_tcp->dest) == 443,
            "post-smuggle-fin resume changed the restored TCP tuple");
    require(memoryEqual((const uint8_t *) sbufGetRawPtr(restored) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
                        original_payload,
                        sizeof(original_payload)),
            "post-smuggle-fin resume changed the restored payload");
    require(sbufGetRecalculateChecksum(captured[0]), "post-smuggle-fin resume lost the portghost checksum request");
    require(packettunnelConsumeChecksumRequest(restored), "post-smuggle-fin resumed packet could not be checksummed");

    recycleCaptured(env);
    destroyTestTunnel(t);
}

static void testAlreadyMappedEgressUnwraps(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    state->trick_proto_swap            = true;
    state->trick_proto_swap_tcp_number = 143;

    sbuf_t        *buf = makeTcpPacket(env, 96);
    struct ip_hdr *ip  = (struct ip_hdr *) sbufGetMutablePtr(buf);
    IPH_PROTO_SET(ip, 143);
    require(calcIpv4HeaderChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)),
            "failed to checksum mapped-layer fixture");

    sbufSetRecalculateChecksum(buf, true);
    ipmanipulatorEmitUpstream(t, env->line, buf, tunnelNextUpstreamPayload);

    require(captured_count == 1, "layered egress did not forward exactly one packet");
    const struct ip_hdr *wire_ip = (const struct ip_hdr *) sbufGetRawPtr(captured[0]);
    require(IPH_PROTO(wire_ip) == IPPROTO_TCP, "the upstream unwrapping layer re-mapped the packet");
    require(! sbufGetRecalculateChecksum(captured[0]), "layered mapped packet left a checksum request pending");
    requireValidIpv4HeaderChecksum(captured[0]);
    requireTcpChecksumMatchesRealProtocol(captured[0]);

    recycleCaptured(env);
    destroyTestTunnel(t);
}

static void testTuplePreservingHelperEgress(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    state->trick_source_port_ghost     = true;
    state->trick_dest_port_ghost       = true;
    state->trick_proto_swap            = true;
    state->trick_proto_swap_tcp_number = 143;

    sbuf_t  *buf          = makeTcpPacket(env, 96);
    uint32_t original_len = sbufGetLength(buf);

    sbufSetRecalculateChecksum(buf, true);
    ipmanipulatorEmitUpstreamPreservingTuple(t, env->line, buf, tunnelNextUpstreamPayload);

    require(captured_count == 1, "tuple-preserving egress did not forward exactly one packet");
    const struct ip_hdr  *wire_ip = (const struct ip_hdr *) sbufGetRawPtr(captured[0]);
    const struct tcp_hdr *wire_tcp =
        (const struct tcp_hdr *) ((const uint8_t *) sbufGetRawPtr(captured[0]) + sizeof(struct ip_hdr));
    require(IPH_PROTO(wire_ip) == 143, "tuple-preserving egress omitted protocol swap");
    require(sbufGetLength(captured[0]) == original_len, "tuple-preserving egress appended a portghost trailer");
    require(lwip_ntohs(wire_tcp->src) == 12345 && lwip_ntohs(wire_tcp->dest) == 443,
            "tuple-preserving egress changed the helper branch ports");
    require(! sbufGetRecalculateChecksum(captured[0]), "tuple-preserving packet left a checksum request pending");
    requireValidIpv4HeaderChecksum(captured[0]);
    requireTcpChecksumMatchesRealProtocol(captured[0]);

    recycleCaptured(env);
    destroyTestTunnel(t);
}

static void runPortghostSegmentationCase(test_env_t *env, bool ghost_dest)
{
    tunnel_t               *t      = createTestTunnel(env, capturePacket);
    ipmanipulator_tstate_t *state  = tunnelGetState(t);
    state->mtu                     = 100;
    state->trick_source_port_ghost = true;
    state->trick_dest_port_ghost   = ghost_dest;

    const uint16_t packet_len         = 213;
    const uint32_t headers_len        = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr);
    const uint32_t source_payload_len = packet_len - headers_len;
    uint8_t        source_payload[packet_len - sizeof(struct ip_hdr) - sizeof(struct tcp_hdr)];
    sbuf_t        *buf       = makeTcpPacket(env, packet_len);
    struct ip_hdr *source_ip = (struct ip_hdr *) sbufGetMutablePtr(buf);
    IPH_OFFSET_SET(source_ip, lwip_htons(IP_RF | IP_DF));
    require(calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)),
            "failed to checksum the DF segmentation fixture");
    memoryCopy(source_payload, (const uint8_t *) sbufGetRawPtr(buf) + headers_len, source_payload_len);

    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, buf, tunnelNextUpstreamPayload),
            "segmentation unexpectedly killed the packet line");
    require(captured_count > 1, "oversized packet was not segmented");

    uint8_t  reassembled[sizeof(source_payload)];
    uint32_t reassembled_len = 0;
    for (uint32_t i = 0; i < captured_count; ++i)
    {
        sbuf_t              *segment = captured[i];
        require(sbufGetRecalculateChecksum(segment), "generated segment did not carry its own checksum request");
        const struct ip_hdr *ip      = (const struct ip_hdr *) sbufGetRawPtr(segment);

        require(sbufGetLength(segment) <= state->mtu, "portghost segment exceeded state->mtu");
        require(lwip_ntohs(IPH_LEN(ip)) == sbufGetLength(segment),
                "segment IPv4 total length does not match its buffer");
        require((lwip_ntohs(IPH_OFFSET(ip)) & (IP_RF | IP_DF)) == (IP_RF | IP_DF),
                "TCP segmentation cleared a non-fragment IPv4 flag");
        require((lwip_ntohs(IPH_OFFSET(ip)) & (IP_MF | IP_OFFMASK)) == 0,
                "TCP segmentation retained IPv4 fragment state");
        require(portghosttrickRestore(t, env->line, &segment), "segment did not carry a restorable trailer");
        require(segment != NULL, "portghost restore consumed a valid segment");

        const struct tcp_hdr *tcp =
            (const struct tcp_hdr *) ((const uint8_t *) sbufGetRawPtr(segment) + sizeof(struct ip_hdr));
        require(lwip_ntohs(tcp->src) == 12345 && lwip_ntohs(tcp->dest) == 443,
                "segment restored to the wrong TCP tuple");

        uint32_t restored_payload_len = sbufGetLength(segment) - sizeof(struct ip_hdr) - sizeof(struct tcp_hdr);
        require(reassembled_len + restored_payload_len <= sizeof(reassembled), "reassembled payload overflow");
        memoryCopy(reassembled + reassembled_len,
                   (const uint8_t *) sbufGetRawPtr(segment) + headers_len,
                   restored_payload_len);
        reassembled_len += restored_payload_len;

        captured[i] = segment;
    }

    require(reassembled_len == source_payload_len, "restored segments have the wrong total payload length");
    require(memoryEqual(reassembled, source_payload, source_payload_len),
            "restored segment payloads do not reconstruct the source payload");

    recycleCaptured(env);

    destroyTestTunnel(t);
}

static void testPortghostSegmentation(test_env_t *env)
{

    runPortghostSegmentationCase(env, false);
    runPortghostSegmentationCase(env, true);

    tunnel_t               *t      = createTestTunnel(env, capturePacket);
    ipmanipulator_tstate_t *state  = tunnelGetState(t);
    state->trick_source_port_ghost = true;
    state->trick_dest_port_ghost   = true;

    /* Deliberately corrupt constructed state to exercise subtraction safety. */
    state->mtu      = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) + 4U;
    sbuf_t *buf     = makeTcpPacket(env, 80);
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, buf, tunnelNextUpstreamPayload),
            "header/trailer boundary unexpectedly killed the packet line");
    require(captured_count == 0, "header/trailer boundary did not bail before underflow");

    destroyTestTunnel(t);
}

static void testTrailerBoundaryAndExactFitGrowth(test_env_t *env)
{
    tunnel_t               *t         = createTestTunnel(env, capturePacket);
    ipmanipulator_tstate_t *state     = tunnelGetState(t);
    uint16_t                saved_mtu = state->mtu;

    state->trick_source_port_ghost = true;
    state->trick_dest_port_ghost   = true;

    state->mtu       = 100;
    sbuf_t *boundary = makeTcpPacket(env, 96);
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, boundary, tunnelNextUpstreamPayload),
            "prospective-MTU boundary unexpectedly killed the line");
    require(captured_count == 1 && sbufGetLength(captured[0]) == state->mtu,
            "prospective-MTU boundary was not emitted as one exact-MTU packet");
    recycleCaptured(env);

    sbuf_t  *exact_fit = sbufCreate(sizeof(struct ip_hdr) + sizeof(struct tcp_hdr));
    uint32_t exact_len = sbufGetWritableCapacity(exact_fit);
    require(exact_len >= sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) && exact_len <= UINT16_MAX - 4U,
            "exact-fit buffer fixture has an unusable capacity");
    sbuf_t *source = makeTcpPacket(env, (uint16_t) exact_len);
    sbufSetLength(exact_fit, exact_len);
    memoryCopy(sbufGetMutablePtr(exact_fit), sbufGetRawPtr(source), exact_len);
    lineReuseBuffer(env->line, source);

    uint32_t old_capacity = sbufGetWritableCapacity(exact_fit);
    require(sbufGetLength(exact_fit) == old_capacity, "exact-fit fixture retained spare writable capacity");
    sbufSetRecalculateChecksum(exact_fit, true);
    require(portghosttrickApply(t, env->line, &exact_fit), "exact-fit portghost append was rejected");
    require(sbufGetRecalculateChecksum(exact_fit), "portghost growth lost an earlier checksum request");
    require(exact_fit != NULL && sbufGetLength(exact_fit) == exact_len + 4U,
            "exact-fit portghost append did not grow by its trailer length");
    require(sbufGetWritableCapacity(exact_fit) > old_capacity,
            "exact-fit portghost append did not reserve a larger buffer");
    require(portghosttrickRestore(t, env->line, &exact_fit), "exact-fit portghost packet was not restorable");
    require(exact_fit != NULL && sbufGetLength(exact_fit) == exact_len,
            "exact-fit portghost round trip changed the packet length");
    require(sbufGetRecalculateChecksum(exact_fit), "portghost restore did not mark the surviving buffer");
    sbufDestroy(exact_fit);

    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testPreservedFlagsAndPortghostSegmentTogether(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    uint16_t                saved_mtu  = state->mtu;
    state->trick_source_port_ghost     = true;
    state->trick_dest_port_ghost       = true;
    state->trick_preserve_tcp_bitflags = true;
    state->trick_tcp_bit_changes       = true;
    state->up_tcp_bit_syn_action       = kDvsOff;

    state->mtu                   = 100;
    const uint8_t original_flags = TCP_SYN | TCP_CWR | TCP_ECE | TCP_ACK | TCP_PSH | TCP_FIN;
    sbuf_t       *buf            = makeTcpPacket(env, 160);
    setTcpFlags(buf, original_flags);
    uint8_t source_payload[120];
    memoryCopy(source_payload,
               (const uint8_t *) sbufGetRawPtr(buf) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
               sizeof(source_payload));

    tcpbitchangetrickUpstreamPayload(t, env->line, &buf);
    require(buf != NULL, "preserved-flags encoder consumed a segmentable packet");
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, buf, tunnelNextUpstreamPayload),
            "combined trailer segmentation unexpectedly killed the line");
    require(captured_count == 3, "combined flag/portghost trailers did not produce three segments");

    uint32_t expected_offsets[]    = {0, 55, 110};
    uint8_t  expected_live_flags[] = {
        TCP_CWR | TCP_ECE | TCP_ACK, TCP_ECE | TCP_ACK, TCP_ECE | TCP_ACK | TCP_PSH | TCP_FIN};
    uint8_t expected_original_flags[] = {
        TCP_SYN | TCP_CWR | TCP_ECE | TCP_ACK, TCP_ECE | TCP_ACK, TCP_ECE | TCP_ACK | TCP_PSH | TCP_FIN};

    for (uint32_t i = 0; i < captured_count; ++i)
    {
        const uint8_t        *packet = sbufGetRawPtr(captured[i]);
        const struct ip_hdr  *ip     = (const struct ip_hdr *) packet;
        const struct tcp_hdr *tcp    = (const struct tcp_hdr *) (packet + sizeof(struct ip_hdr));
        require(sbufGetLength(captured[i]) <= state->mtu, "combined trailer segment exceeded the MTU");
        require(lwip_ntohl(tcp->seqno) == 1000U + expected_offsets[i] + (i == 0 ? 0U : 1U),
                "combined trailer segment has discontinuous SYN-aware sequence space");
        require(getTcpFlags(tcp) == expected_live_flags[i], "live TCP flags were placed on the wrong segment");
        require(packet[lwip_ntohs(IPH_LEN(ip)) - 5U] == expected_original_flags[i],
                "original-flags metadata was not derived independently per segment");
    }

    sbuf_t *wire_segments[3];
    memoryCopy(wire_segments, captured, sizeof(wire_segments));
    memoryZero(captured, sizeof(captured));
    captured_count = 0;

    for (uint32_t i = 0; i < ARRAY_SIZE(wire_segments); ++i)
    {
        tunnelPrevDownstreamPayload(t->next, env->line, wire_segments[i]);
    }

    require(captured_count == 3, "combined trailer segments were not independently restorable");
    uint8_t  reassembled[sizeof(source_payload)];
    uint32_t reassembled_len = 0;
    for (uint32_t i = 0; i < captured_count; ++i)
    {
        const uint8_t        *packet      = sbufGetRawPtr(captured[i]);
        const struct ip_hdr  *ip          = (const struct ip_hdr *) packet;
        const struct tcp_hdr *tcp         = (const struct tcp_hdr *) (packet + sizeof(struct ip_hdr));
        uint32_t              payload_len = lwip_ntohs(IPH_LEN(ip)) - sizeof(struct ip_hdr) - sizeof(struct tcp_hdr);

        require(getTcpFlags(tcp) == expected_original_flags[i],
                "restoration did not recover the segment's original TCP flags");
        memoryCopy(reassembled + reassembled_len, packet + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr), payload_len);
        reassembled_len += payload_len;
    }
    require(reassembled_len == sizeof(source_payload) &&
                memoryEqual(reassembled, source_payload, sizeof(source_payload)),
            "combined trailer restoration lost or treated payload as metadata");

    recycleCaptured(env);

    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testUnsupportedOversizedPacketsDrop(test_env_t *env)
{
    tunnel_t               *t         = createTestTunnel(env, capturePacket);
    ipmanipulator_tstate_t *state     = tunnelGetState(t);
    uint16_t                saved_mtu = state->mtu;

    state->trick_source_port_ghost = true;
    state->trick_dest_port_ghost   = true;
    state->mtu                     = 80;

    sbuf_t *rst = makeTcpPacket(env, 100);
    setTcpFlags(rst, TCP_RST | TCP_ACK);
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, rst, tunnelNextUpstreamPayload),
            "oversized RST drop unexpectedly killed the line");
    require(captured_count == 0, "oversized RST packet was partially emitted");

    sbuf_t *urg = makeTcpPacket(env, 100);
    setTcpFlags(urg, TCP_URG | TCP_ACK);
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, urg, tunnelNextUpstreamPayload),
            "oversized URG drop unexpectedly killed the line");
    require(captured_count == 0, "oversized URG packet was partially emitted");

    state->trick_preserve_tcp_bitflags = true;
    state->trick_tcp_bit_changes       = true;
    state->up_tcp_bit_rst_action       = kDvsOff;

    rst = makeTcpPacket(env, 100);
    setTcpFlags(rst, TCP_RST | TCP_ACK);
    tcpbitchangetrickUpstreamPayload(t, env->line, &rst);
    require(rst != NULL, "preserved RST fixture was consumed before final egress");
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, rst, tunnelNextUpstreamPayload),
            "preserved-original RST drop unexpectedly killed the line");
    require(captured_count == 0, "preserved-original RST evaded segmentation rejection");

    state->up_tcp_bit_rst_action = kDvsNoAction;
    state->up_tcp_bit_urg_action = kDvsOff;

    urg = makeTcpPacket(env, 100);
    setTcpFlags(urg, TCP_URG | TCP_ACK);
    tcpbitchangetrickUpstreamPayload(t, env->line, &urg);
    require(urg != NULL, "preserved URG fixture was consumed before final egress");
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, urg, tunnelNextUpstreamPayload),
            "preserved-original URG drop unexpectedly killed the line");
    require(captured_count == 0, "preserved-original URG evaded segmentation rejection");

    state->up_tcp_bit_urg_action   = kDvsNoAction;
    state->down_tcp_bit_rst_action = kDvsOff;

    rst = makeTcpPacket(env, 100);
    setTcpFlags(rst, TCP_RST | TCP_ACK);
    tcpbitchangetrickDownstreamPayload(t, env->line, &rst);
    require(rst != NULL, "downstream preserved RST fixture was consumed before final egress");
    ipmanipulatorSendDownstreamFinal(t, env->line, rst);
    require(captured_count == 0, "downstream preserved-original RST evaded segmentation rejection");

    state->down_tcp_bit_rst_action = kDvsNoAction;
    state->down_tcp_bit_urg_action = kDvsOff;

    urg = makeTcpPacket(env, 100);
    setTcpFlags(urg, TCP_URG | TCP_ACK);
    tcpbitchangetrickDownstreamPayload(t, env->line, &urg);
    require(urg != NULL, "downstream preserved URG fixture was consumed before final egress");
    ipmanipulatorSendDownstreamFinal(t, env->line, urg);
    require(captured_count == 0, "downstream preserved-original URG evaded segmentation rejection");

    state->trick_preserve_tcp_bitflags = false;
    state->trick_tcp_bit_changes       = false;
    state->down_tcp_bit_urg_action     = kDvsNoAction;

    sbuf_t *udp = makeUdpPacket(env, 77);
    require(ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, udp, tunnelNextUpstreamPayload),
            "oversized UDP drop unexpectedly killed the line");
    require(captured_count == 0, "oversized UDP packet was emitted instead of dropped");

    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testDownstreamEncoderAndPostSegmentationDuplication(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state      = tunnelGetState(t);
    uint16_t                saved_mtu  = state->mtu;
    state->trick_preserve_tcp_bitflags = true;
    state->down_tcp_bit_syn_action     = kDvsOff;
    state->mtu                         = 80;

    sbuf_t *downstream = makeTcpPacket(env, 120);
    setTcpFlags(downstream, TCP_SYN | TCP_ACK | TCP_PSH);
    struct ip_hdr *downstream_ip = (struct ip_hdr *) sbufGetMutablePtr(downstream);
    IPH_OFFSET_SET(downstream_ip, lwip_htons(IP_RF | IP_DF));
    require(calcFullPacketChecksum(sbufGetMutablePtr(downstream), sbufGetLength(downstream)),
            "failed to checksum downstream IPv4-flags fixture");
    tcpbitchangetrickDownstreamPayload(t, env->line, &downstream);
    require(downstream != NULL, "downstream preserved-flags encoder consumed its packet");
    ipmanipulatorSendDownstreamFinal(t, env->line, downstream);
    require(captured_count == 3, "downstream preserved-flags encoder did not use final segmentation");
    for (uint32_t i = 0; i < captured_count; ++i)
    {
        require(sbufGetLength(captured[i]) <= state->mtu, "downstream segment exceeded the MTU");
        const struct ip_hdr *segment_ip = (const struct ip_hdr *) sbufGetRawPtr(captured[i]);
        require((lwip_ntohs(IPH_OFFSET(segment_ip)) & (IP_RF | IP_DF)) == (IP_RF | IP_DF),
                "downstream segmentation cleared a non-fragment IPv4 flag");
        require((lwip_ntohs(IPH_OFFSET(segment_ip)) & (IP_MF | IP_OFFMASK)) == 0,
                "downstream segmentation retained IPv4 fragment state");
    }
    recycleCaptured(env);

    state->trick_preserve_tcp_bitflags  = false;
    state->down_tcp_bit_syn_action      = kDvsNoAction;
    state->trick_source_port_ghost      = true;
    state->trick_packet_duplicate       = true;
    state->trick_packet_duplicate_count = 2;
    state->mtu                          = 80;

    sbuf_t *upstream = makeTcpPacket(env, 120);
    ipmanipulatorSendUpstreamFinal(t, env->line, upstream);
    require(captured_count == 9, "packet duplication did not run after three-way segmentation");
    for (uint32_t group = 0; group < 3; ++group)
    {
        const struct ip_hdr  *ip0  = (const struct ip_hdr *) sbufGetRawPtr(captured[group * 3U]);
        const struct tcp_hdr *tcp0 = (const struct tcp_hdr *) ((const uint8_t *) ip0 + sizeof(struct ip_hdr));
        for (uint32_t copy = 1; copy < 3; ++copy)
        {
            const struct ip_hdr  *ip  = (const struct ip_hdr *) sbufGetRawPtr(captured[group * 3U + copy]);
            const struct tcp_hdr *tcp = (const struct tcp_hdr *) ((const uint8_t *) ip + sizeof(struct ip_hdr));
            require(lwip_ntohl(tcp->seqno) == lwip_ntohl(tcp0->seqno),
                    "post-segmentation duplicates crossed segment boundaries");
        }
    }
    recycleCaptured(env);

    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testSegmentsStopAtBypass(test_env_t *env)
{
    tunnel_t               *t         = createTestTunnel(env, captureFirstThenBypass);
    ipmanipulator_tstate_t *state     = tunnelGetState(t);
    uint16_t                saved_mtu = state->mtu;

    state->trick_source_port_ghost = true;
    state->mtu                     = 80;

    sbuf_t *buf = makeTcpPacket(env, 180);
    require(! ipmanipulatorSendWithForwardMaybeSegmented(t, env->line, buf, tunnelNextUpstreamPayload),
            "multi-segment send reported a bypassed relay as active");
    require(captured_count == 1, "multi-segment send continued after relay bypass");

    require(lineIsAlive(env->line) && ! lineCanStartWork(env->line, t), "bypass changed line lifetime");
    recycleCaptured(env);
    state->mtu = saved_mtu;
    destroyTestTunnel(t);
}

static void testDuplicateStopsAtBypass(test_env_t *env)
{
    for (unsigned down = 0; down < 2; ++down)
    {
        tunnel_t               *t           = createTestTunnel(env, captureFirstThenBypass);
        ipmanipulator_tstate_t *state       = tunnelGetState(t);
        state->trick_packet_duplicate       = true;
        state->trick_packet_duplicate_count = 2;
        sbuf_t *buf = makeTcpPacket(env, 97);
        sbufSetRecalculateChecksum(buf, true);
        if (down)
            tunnelPrevDownstreamPayload(t->next, env->line, buf);
        else
            tunnelNextUpstreamPayload(t->prev, env->line, buf);
        require(! lineCanStartWork(env->line, t) && captured_count == 1,
                "duplicate delivery continued after its callback bypassed the relay");
        require(sbufGetRecalculateChecksum(captured[0]), "first duplicate lost the original packet request");
        require(atomicLoadU32Relaxed(&env->line->allocation_refs) == 1,
                "duplicate closure leaked its temporary line reference");
        require(lineIsAlive(env->line) && ! lineCanStartWork(env->line, t), "bypass changed line lifetime");
        recycleCaptured(env);
        destroyTestTunnel(t);
    }
}

static void testSniBlenderBoundsAndProtocolSwap(test_env_t *env)
{
    tunnel_t *t = createTestTunnel(env, capturePacket);

    ipmanipulator_tstate_t *state          = tunnelGetState(t);
    state->trick_sni_blender_packets_count = 2;
    state->trick_proto_swap                = true;
    state->trick_proto_swap_tcp_number     = 143;

    sbuf_t *short_buf = sbufCreate(12);
    sbufSetLength(short_buf, 12);
    memoryZero(sbufGetMutablePtr(short_buf), 12);
    require(! sniblendertrickUpstreamPayload(t, env->line, short_buf), "short SNI Blender packet was accepted");
    sbufDestroy(short_buf);

    sbuf_t  *buf = makeTcpPacket(env, 800);
    uint8_t *tls = sbufGetMutablePtr(buf) + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr);
    tls[0]       = 0x16;
    tls[1]       = 0x03;
    tls[2]       = 0x03;
    tls[5]       = 0x01;
    require(calcFullPacketChecksum(sbufGetMutablePtr(buf), sbufGetLength(buf)),
            "failed to checksum oversized SNI Blender packet");

    tls[7] ^= 1;
    sbufSetRecalculateChecksum(buf, true);
    require(sniblendertrickUpstreamPayload(t, env->line, buf), "oversized SNI Blender packet was not handled");
    require(captured_count == 2, "SNI Blender emitted the wrong fragment count");

    sbuf_t *reassembled              = makeTcpPacket(env, 800);
    bool saw_heap_backed_fragment = false;
    for (uint32_t i = 0; i < captured_count; ++i)
    {
        const struct ip_hdr *ip = (const struct ip_hdr *) sbufGetRawPtr(captured[i]);
        require(lwip_ntohs(IPH_LEN(ip)) == sbufGetLength(captured[i]), "SNI Blender fragment length is inconsistent");
        require(IPH_PROTO(ip) == 143, "SNI Blender fragment bypassed the egress protocol swap");
        requireValidIpv4HeaderChecksum(captured[i]);
        saw_heap_backed_fragment |= sbufGetTotalCapacityNoPadding(captured[i]) > kTestLargeBuffer;
        uint32_t       start      = (lwip_ntohs(IPH_OFFSET(ip)) & IP_OFFMASK) * 8U;
        struct ip_hdr *mutable_ip = (struct ip_hdr *) sbufGetMutablePtr(captured[i]);
        mutable_ip->src.addr      = PP_HTONL(0xcb00711e);
        mutable_ip->dest.addr     = PP_HTONL(0xc000020a);
        require(protoswapApply(t, env->line, captured[i]), "SNI Blender fragment decode failed");
        memcpy(sbufGetMutablePtr(reassembled) + IPH_HL_BYTES(ip) + start,
               sbufGetMutablePtr(captured[i]) + IPH_HL_BYTES(ip),
               sbufGetLength(captured[i]) - IPH_HL_BYTES(ip));
    }
    require(saw_heap_backed_fragment, "oversized SNI Blender fragment did not use a heap-backed buffer");
    struct ip_hdr *reassembled_ip = (struct ip_hdr *) sbufGetMutablePtr(reassembled);
    reassembled_ip->src.addr      = PP_HTONL(0xcb00711e);
    reassembled_ip->dest.addr     = PP_HTONL(0xc000020a);
    requireTcpChecksumMatchesRealProtocol(reassembled);
    lineReuseBuffer(env->line, reassembled);

    recycleCaptured(env);
    destroyTestTunnel(t);
}

static void countInit(tunnel_t *t, line_t *l)
{
    discard l;

    for (uint32_t i = 0; i < ARRAY_SIZE(init_targets); ++i)
    {
        if (init_targets[i] == t)
        {
            init_counts[i] += 1;
            return;
        }
    }
    require(false, "unexpected Init target");
}

static void resetInitCounters(tunnel_t *normal, tunnel_t *helper1, tunnel_t *helper2)
{
    init_targets[0] = normal;
    init_targets[1] = helper1;
    init_targets[2] = helper2;
    memoryZero(init_counts, sizeof(init_counts));
}

static node_t packetSink(const char *name)
{
    return (node_t) {
        .type                  = (char *) "PacketSink",
        .name                  = (char *) name,
        .hash_name             = calcHashBytes(name, stringLength(name)),
        .flags                 = kNodeFlagChainEnd,
        .layer_group           = kNodeLayer3,
        .layer_group_prev_node = kNodeLayer3,
        .layer_group_next_node = kNodeLayerNone,
        .can_have_prev         = true,
    };
}

static void testHelperInitDeduplication(test_env_t *env)
{
    // Resolve the two optional outputs independently even if they name one entry.
    for (size_t branches = 0; branches <= 2; ++branches)
    {
        node_t outputs[]              = {packetSink("default"), packetSink("first"), packetSink("second")};
        node_t owner                  = nodeIpManipulatorGet();
        owner.name                    = (char *) "transform";
        owner.hash_name               = calcHashBytes(owner.name, stringLength(owner.name));
        owner.next                    = outputs[0].name;
        owner.hash_next               = outputs[0].hash_name;
        node_t   source               = {.type                  = (char *) "PacketSource",
                                         .name                  = (char *) "source",
                                         .hash_name             = calcHashBytes("source", 6),
                                         .flags                 = kNodeFlagChainHead,
                                         .layer_group           = kNodeLayer3,
                                         .layer_group_prev_node = kNodeLayerNone,
                                         .layer_group_next_node = kNodeLayer3,
                                         .can_have_next         = true,
                                         .next                  = owner.name,
                                         .hash_next             = owner.hash_name};
        tunnel_t head                 = {.node = &source};
        source.instance               = &head;
        tunnel_t normal               = {.node = &outputs[0], .fnInitU = countInit};
        tunnel_t helper1              = {.node = &outputs[1], .fnInitU = countInit};
        tunnel_t helper2              = {.node = &outputs[2], .fnInitU = countInit};
        outputs[0].instance           = &normal;
        outputs[1].instance           = &helper1;
        outputs[2].instance           = &helper2;
        tunnel_t *t                   = createPacketTransform();
        owner.instance                = t;
        t->node                       = &owner;
        ipmanipulator_tstate_t *state = tunnelGetState(t);
        if (branches)
        {
            t->onDescribe                       = ipmanipulatorDescribe;
            state->trick_real_sni_upstream_node = &outputs[1];
            state->trick_real_fin_upstream_node = &outputs[branches];
        }
        tunnel_t            *roots[] = {&head, t, &normal, &helper1, &helper2};
        tunnel_chain_t      *chains[ARRAY_SIZE(roots)];
        size_t               count;
        ww_startup_context_t startup = {0};
        wwStartupContextBegin(&startup);
        require(topologyBuild(roots, 3 + branches, 1, chains, &count) && count == 1, "packet branch assembly");
        tunnel_chain_t *chain = chains[0];
        require(chain->tunnels.len == 3 + branches && head.next == t && t->next == &normal,
                "wrong branch membership or default");
        require(state->trick_real_sni_upstream_tunnel == (branches ? &helper1 : NULL) &&
                    state->trick_real_fin_upstream_tunnel == (branches ? outputs[branches].instance : NULL),
                "missing or incorrect branch entry");
        require(chain->layer_solution_ready && chain->contains_packet_node && ! chain->finalized,
                "solver did not recognize the packet path before finalization");
        require(tunnelchainFinalize(chain), "packet branch finalization");
        require(wwStartupSucceeded(wwStartupContextEnd(&startup)), "packet branch startup");
        env->line = tunnelchainGetWorkerPacketLine(chain, 0);
        resetInitCounters(&normal, &helper1, &helper2);
        tunnelNextUpstreamInit(&head, env->line);
        require(init_counts[0] == 1 && init_counts[1] == (branches >= 1) && init_counts[2] == (branches == 2),
                "each distinct output must receive Init once");
        twfChainDestroy(chain);
        tunnelDestroy(t);
        memoryFree(owner.type);
    }
}

static tunnel_t *createFromSettings(const char *settings_text)
{
    cJSON *settings = cJSON_Parse(settings_text);
    require(settings != NULL, "failed to parse IpManipulator settings fixture");

    node_t    node = {.node_settings_json = settings};
    tunnel_t *t    = ipmanipulatorCreate(&node);
    cJSON_Delete(settings);
    return t;
}

static void testProtocolSwapConfigurationValidation(void)
{
    /* Literal TCP/UDP replacements are allowed, including cross-mapped protocols. */
    const struct
    {
        const char *settings;
        int         tcp_number;
        int         udp_number;
    } accepted[] = {
        {"{\"protoswap\":17}", 17, -1},
        {"{\"protoswap-tcp\":17}", 17, -1},
        {"{\"protoswap-tcp\":6}", 6, -1},
        {"{\"protoswap-udp\":6}", -1, 6},
        {"{\"protoswap-udp\":17}", -1, 17},
        {"{\"protoswap-tcp\":17,\"protoswap-udp\":6}", 17, 6},
        {"{\"protoswap-tcp\":143,\"protoswap-udp\":144}", 143, 144},
        {"{\"protoswap-tcp\":143}", 143, -1},
    };

    for (size_t i = 0; i < ARRAY_SIZE(accepted); ++i)
    {
        tunnel_t *t = createFromSettings(accepted[i].settings);
        require(t != NULL, "allowed protocol-swap configuration was rejected");
        ipmanipulator_tstate_t *state = tunnelGetState(t);
        require(state->trick_proto_swap, "configured protocol swap was not enabled");
        require(state->trick_proto_swap_tcp_number == accepted[i].tcp_number &&
                    state->trick_proto_swap_udp_number == accepted[i].udp_number,
                "protocol-swap configuration did not preserve the selected mappings");
        ipmanipulatorDestroy(t, wwLifecycleStartupRollback());
    }

    require(createFromSettings("{\"protoswap-tcp-2\":144}") == NULL,
            "removed secondary TCP protocol swap was accepted alone");
    require(createFromSettings("{\"protoswap-tcp\":143,\"protoswap-tcp-2\":144}") == NULL,
            "removed secondary TCP protocol swap was accepted with protoswap-tcp");
    require(createFromSettings("{\"source-port-ghost\":true,\"protoswap-tcp-2\":144}") == NULL,
            "removed secondary TCP protocol swap was accepted with another trick");
    require(createFromSettings("{\"protoswap-tcp\":143,\"protoswap-udp\":143}") == NULL,
            "shared TCP/UDP replacement protocol was accepted");
}

int main(void)
{
    testCaseSet("ipmanipulator_egress_test");
    CORE_DEFAULT_MTU = 1500;
    require(globalstateInitializeSecureRandom(), "secure random initialization failed");
    require(frandGlobalInit(), "random initialization failed");
    frandInit();
    checkSumInit();
    testProtocolSwapConfigurationValidation();

    test_env_t env;
    envSetup(&env);
#ifdef TEST_PROTOSWAP_IPOVERRIDER
    testAddressTranslationAcrossEndpoints(&env);
#endif
    testPendingRequestsAndDuplicateDirections(&env);
    testDuplicateRequestsSurviveReentry(&env);
    testEgressOrderAndDownstreamRoundTrip(&env);
    testDownstreamResumeAfterSmuggleFinDoesNotRepeatRestoration(&env);
    testAlreadyMappedEgressUnwraps(&env);
    testTuplePreservingHelperEgress(&env);
    testPortghostSegmentation(&env);
    testTrailerBoundaryAndExactFitGrowth(&env);
    testPreservedFlagsAndPortghostSegmentTogether(&env);
    testUnsupportedOversizedPacketsDrop(&env);
    testDownstreamEncoderAndPostSegmentationDuplication(&env);
    testSegmentsStopAtBypass(&env);
    testDuplicateStopsAtBypass(&env);
    testSniBlenderBoundsAndProtocolSwap(&env);
    testHelperInitDeduplication(&env);
    envTeardown(&env);
    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    return 0;
}
