/*
 * Covers: ipmanipulator synfin hold; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: testCompleteAndNonTlsPayloadsPassImmediately, testFragmentedHoldCancelsOnSecondSegment,
 * testCrossWorkerCompletionFailsOpenOnOwnerWorkers, testTimeoutFailsOpenAndPreservesPayload,
 * testBypassedTargetTimeoutRecycles, testStaleGenerationAndCleanup, testDroppedScheduleReleasesHold
 * CTest: waterwall.ipmanipulator_synfin_hold_unit
 */
#include "IpManipulator/structure.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "TlsClient/interface.h"
#include "fixtures/managed_lines.h"
#include "fixtures/worker_registry_fixture.h"
#include "iowatcher.h"
#include "tricks/synfinsni/trick.h"
#include "wevent.h"

static test_worker_registry_t g_test_worker_registry;
static const node_t          *expected_tls_child;
static bool                   verify_unrequested_outputs;

enum
{
    kMaxTimedMessages = 8,
    kMaxCaptured      = 32,
    kMaxPacketLength  = 256,
    kClientAddress    = 0x0A000001,
    kClientPort       = 12345,
    kServerPort       = 443,
    kInitialSequence  = 2000
};

static const uint32_t kServerAddress = 0xC0000201U;

typedef struct timed_message_s
{
    wid_t                        wid;
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    uint32_t                     delay_ms;
    void                        *arg1;
    void                        *arg2;
    void                        *arg3;
    bool                         consumed;
} timed_message_t;

typedef struct captured_packet_s
{
    uint16_t len;
    wid_t    wid;
    bool     checksum_requested;
    uint8_t  bytes[kMaxPacketLength];
} captured_packet_t;

typedef struct test_env_s
{
    master_pool_t             *large_master;
    master_pool_t             *small_master;
    master_pool_t             *medium_master;
    master_pool_t             *splice_master;
    master_pool_t             *messages_master;
    master_pool_t             *wios_master;
    buffer_pool_t             *buffer_pools[2];
    threadsafe_generic_pool_t *wios_pools[2];
    wloop_t                   *loops[2];
    worker_t                   workers[3];
    tunnel_t                  *t;
    tunnel_t                  *sink;
    line_t                    *lines[2];
    line_t                    *line;
} test_env_t;

typedef struct flow_snapshot_s
{
    ipmanipulator_synfin_flow_phase_e phase;
    uint64_t                          generation;
    bool                              timer_armed;
    bool                              has_held_packet;
    bool                              exists;
} flow_snapshot_t;

static timed_message_t   timed_messages[kMaxTimedMessages];
static captured_packet_t captured_packets[kMaxCaptured];
static uint32_t          timed_message_count;
static uint32_t          captured_packet_count;
static bool              g_schedule_should_fail;

bool ipmanipulatorSynfinTestScheduleTimed(wid_t wid, WorkerMessageCallback callback,
                                          WorkerMessageCleanupCallback cleanup, uint32_t delay_ms, void *arg1,
                                          void *arg2, void *arg3);


bool ipmanipulatorSynfinTestScheduleTimed(wid_t wid, WorkerMessageCallback callback,
                                          WorkerMessageCleanupCallback cleanup, uint32_t delay_ms, void *arg1,
                                          void *arg2, void *arg3)
{
    if (g_schedule_should_fail)
    {
        cleanup(arg1, arg2, arg3, kWorkerMessageCancelEnqueueFailure);
        return false;
    }

    require(timed_message_count < kMaxTimedMessages, "timed-message capture overflow");
    timed_messages[timed_message_count++] = (timed_message_t) {
        .wid      = wid,
        .callback = callback,
        .cleanup  = cleanup,
        .delay_ms = delay_ms,
        .arg1     = arg1,
        .arg2     = arg2,
        .arg3     = arg3,
    };
    return true;
}

void smugglesnitrickSetFlowPassthrough(tunnel_t *t, uint32_t src_addr, uint32_t dst_addr, uint16_t src_port,
                                       uint16_t dst_port)
{
    discard t;
    discard src_addr;
    discard dst_addr;
    discard src_port;
    discard dst_port;
}

void echsnitrickSetFlowPassthrough(tunnel_t *t, uint32_t src_addr, uint32_t dst_addr, uint16_t src_port,
                                   uint16_t dst_port, uint64_t generation)
{
    discard t;
    discard src_addr;
    discard dst_addr;
    discard src_port;
    discard dst_port;
    discard generation;
}

sbuf_t *tlsclientTunnelGenerateClientHello(tunnel_t *instance, line_t *caller_line, const uint8_t *hostname,
                                           uint32_t hostname_length)
{
    if (! expected_tls_child)
        return NULL;
    require(instance && instance == expected_tls_child->instance && instance->node == expected_tls_child &&
                ! instance->chain,
            "expected the private TLS child");
    require(lineIsOnCurrentWorker(caller_line) && hostname && hostname_length != 0, "invalid private TLS call");
    /* The generator boundary supplies opaque ClientHello bytes to this trick. */
    static const uint8_t generated[] = {0x16, 0x03, 0x03, 0x00, 0x00};
    sbuf_t              *buf         = sbufCreate(sizeof(generated));
    sbufSetLength(buf, sizeof(generated));
    memoryCopy(sbufGetMutablePtr(buf), generated, sizeof(generated));
    return buf;
}

static input_result_t captureUpstream(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;

    require(captured_packet_count < kMaxCaptured, "upstream packet capture overflow");
    captured_packet_t *capture = &captured_packets[captured_packet_count++];
    capture->len               = (uint16_t) sbufGetLength(buf);
    capture->wid                = lineGetWID(l);
    capture->checksum_requested = sbufGetRecalculateChecksum(buf);
    require(capture->len <= kMaxPacketLength, "captured packet is too large");
    require(lineIsOnCurrentWorker(l), "upstream packet was emitted on a non-owner worker");
    memoryCopy(capture->bytes, sbufGetRawPtr(buf), capture->len);
    if (verify_unrequested_outputs)
    {
        require(! capture->checksum_requested, "generated checksum corruption acquired a repair request");
        require(packettunnelConsumeChecksumRequest(buf), "writer rejected generated packet structure");
        require(memoryEqual(capture->bytes, sbufGetRawPtr(buf), capture->len),
                "writer changed intentionally unrequested generated checksums");
    }
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void resetCaptures(void)
{
    memoryZero(timed_messages, sizeof(timed_messages));
    memoryZero(captured_packets, sizeof(captured_packets));
    timed_message_count    = 0;
    captured_packet_count  = 0;
    g_schedule_should_fail = false;
}

static sbuf_t *makeTcpPacket(test_env_t *env, uint32_t seq, uint8_t flags, const uint8_t *payload, uint16_t payload_len)
{
    uint16_t packet_len = (uint16_t) (sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) + payload_len);
    sbuf_t  *buf        = bufferpoolGetSmallBuffer(lineGetBufferPool(env->line));
    sbufSetLength(buf, packet_len);

    uint8_t *packet = sbufGetMutablePtr(buf);
    memoryZero(packet, packet_len);

    struct ip_hdr *ip = (struct ip_hdr *) packet;
    IPH_VHL_SET(ip, 4, sizeof(struct ip_hdr) / 4U);
    IPH_LEN_SET(ip, lwip_htons(packet_len));
    IPH_PROTO_SET(ip, IPPROTO_TCP);
    ip->src.addr  = lwip_htonl(kClientAddress);
    ip->dest.addr = lwip_htonl(kServerAddress);

    struct tcp_hdr *tcp = (struct tcp_hdr *) (packet + sizeof(struct ip_hdr));
    tcp->src            = lwip_htons(kClientPort);
    tcp->dest           = lwip_htons(kServerPort);
    tcp->seqno          = lwip_htonl(seq);
    TCPH_HDRLEN_FLAGS_SET(tcp, sizeof(struct tcp_hdr) / 4U, flags);

    if (payload_len > 0)
    {
        memoryCopy(packet + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr), payload, payload_len);
    }

    require(calcFullPacketChecksum(packet, packet_len), "failed to checksum a fixture packet");
    return buf;
}

static void makeCompleteClientHello(uint8_t payload[43])
{
    memoryZero(payload, 43);
    payload[0] = 0x16;
    payload[1] = 0x03;
    payload[2] = 0x03;
    payload[3] = 0x00;
    payload[4] = 38;
    payload[5] = 0x01;
    payload[6] = 0x00;
    payload[7] = 0x00;
    payload[8] = 34;
}

static void makeFragmentedClientHelloPrefix(uint8_t payload[20])
{
    memoryZero(payload, 20);
    payload[0] = 0x16;
    payload[1] = 0x03;
    payload[2] = 0x03;
    payload[3] = 0x00;
    payload[4] = 59;
    payload[5] = 0x01;
    payload[6] = 0x00;
    payload[7] = 0x00;
    payload[8] = 55;
}

static void sendUpstream(test_env_t *env, uint32_t seq, uint8_t flags, const uint8_t *payload, uint16_t payload_len)
{
    sbuf_t *buf = makeTcpPacket(env, seq, flags, payload, payload_len);
    require(synfinsnitrickUpstreamPayload(env->t, env->line, buf), "synfin-sni did not consume a fixture packet");
}

static void warmFlow(test_env_t *env)
{
    sendUpstream(env, kInitialSequence, TCP_SYN, NULL, 0);
    sendUpstream(env, kInitialSequence + 1U, TCP_ACK, NULL, 0);
    require(captured_packet_count == 2, "synfin-sni warmup packets were not forwarded");
}

static flow_snapshot_t snapshotFlow(test_env_t *env)
{
    ipmanipulator_tstate_t  *state = tunnelGetState(env->t);
    ipmanipulator_flow_key_t key =
        ipmanipulatorFlowKeyMake(lwip_htonl(kClientAddress), kClientPort, lwip_htonl(kServerAddress), kServerPort);
    ipmanipulator_flow_shard_t *shard  = ipmanipulatorFlowTableLockShard(&state->synfin_table, &key);
    flow_snapshot_t             result = {0};

    require(shard != NULL, "synfin-sni flow table is unavailable");
    ipmanipulator_flow_entry_t *entry = ipmanipulatorFlowShardFind(&state->synfin_table, shard, &key);
    if (entry != NULL)
    {
        ipmanipulator_synfin_flow_t *flow = ipmanipulatorFlowEntryRecord(entry);
        result                            = (flow_snapshot_t) {
                                       .phase           = flow->phase,
                                       .generation      = flow->hold_generation,
                                       .timer_armed     = flow->hold_timer_armed,
                                       .has_held_packet = flow->held_packet.buf != NULL,
                                       .exists          = true,
        };
    }
    ipmanipulatorFlowShardUnlock(shard);
    return result;
}

static void fireTimedMessage(uint32_t index)
{
    require(index < timed_message_count && ! timed_messages[index].consumed, "invalid timed-message callback");
    timed_message_t *message = &timed_messages[index];
    message->consumed        = true;
    testWorkerBindWID(message->wid);
    message->callback(NULL, message->arg1, message->arg2, message->arg3);
}

static void cleanupTimedMessage(uint32_t index)
{
    require(index < timed_message_count && ! timed_messages[index].consumed, "invalid timed-message cleanup");
    timed_message_t *message = &timed_messages[index];
    message->consumed        = true;
    testWorkerBindWID(message->wid);
    message->cleanup(message->arg1, message->arg2, message->arg3, kWorkerMessageCancelQuiesced);
}

static void setupEnv(test_env_t *env)
{
    memoryZero(env, sizeof(*env));
    resetCaptures();

    env->large_master    = masterpoolCreateWithCapacity(64);
    env->small_master    = masterpoolCreateWithCapacity(64);
    env->medium_master   = masterpoolCreateWithCapacity(64);
    env->splice_master   = masterpoolCreateWithCapacity(64);
    env->messages_master = masterpoolCreateWithCapacity(64);
    env->wios_master     = masterpoolCreateWithCapacity(64);
    workerMessagesInstallMasterPoolCallbacks(env->messages_master);

    for (wid_t wid = 0; wid < 2; ++wid)
    {
        env->buffer_pools[wid] = bufferpoolCreate(env->large_master,
                                                  env->medium_master,
                                                  env->small_master,
                                                  64,
                                                  4096,
                                                  MEDIUM_BUFFER_SIZE_RAM_HIGH,
                                                  512,
                                                  4096,
                                                  4096);
        env->wios_pools[wid] =
            threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wios_master, sizeof(wio_t), 64);
        env->loops[wid]         = wloopCreate(0, env->buffer_pools[wid], wid);
        env->loops[wid]->status = WLOOP_STATUS_RUNNING;
        iowatcherInit(env->loops[wid]);

        env->workers[wid].wid            = wid;
        env->workers[wid].loop           = env->loops[wid];
        env->workers[wid].buffer_pool    = env->buffer_pools[wid];
        env->workers[wid].wios_pool      = env->wios_pools[wid];
        mutexInit(&env->workers[wid].control_mutex);
        workerMessagesInit(&env->workers[wid]);
        workerMessagesOpenAdmission(&env->workers[wid]);

    }
    env->workers[2].wid = 2;

    GSTATE.workers_count                  = 2;
    GSTATE.shortcut_buffer_pools          = env->buffer_pools;
    GSTATE.shortcut_loops                 = env->loops;
    GSTATE.shortcut_wios_pools            = env->wios_pools;
    GSTATE.masterpool_buffer_pools_large  = env->large_master;
    GSTATE.masterpool_buffer_pools_small  = env->small_master;
    GSTATE.masterpool_buffer_pools_medium = env->medium_master;

    GSTATE.masterpool_messages = env->messages_master;
    testWorkerRegistryInstallTable(&g_test_worker_registry, env->workers);
    testWorkerBindWID(0);

    static node_t node = {.name = (char *) "ipmanipulator-synfin-hold-test", .type = (char *) "TestTunnel"};
    env->t             = tunnelCreate(&node, sizeof(ipmanipulator_tstate_t), 0);
    env->sink          = tunnelCreate(&node, 0, 0);
    require(env->t != NULL && env->sink != NULL, "failed to create synfin-sni test tunnels");
    tunnel_t *previous = tunnelCreate(NULL, 0, 0);
    require(previous != NULL, "packet predecessor allocation failed");
    tunnelBind(previous, env->t);
    tunnelBind(env->t, env->sink);
    tunnel_t       *path[] = {previous, env->t, env->sink};
    tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), true, 2);
    for (wid_t wid = 0; wid < 2; ++wid)
        env->lines[wid] = tunnelchainGetWorkerPacketLine(chain, wid);
    env->line             = env->lines[0];
    env->sink->fnPayloadU = captureUpstream;

    ipmanipulator_tstate_t *state = tunnelGetState(env->t);
    state->mtu                    = 1500;
    atomicLogRateLimiterInitialize(&state->worker_mismatch_guidance_limiter);
    state->trick_stateful_flow_limit        = kIpManipulatorFlowLimitMin;
    state->trick_synfin_sni                 = true;
    state->trick_synfin_sni_hold_timeout_ms = 50;
    atomicStoreU64Relaxed(&state->delay_barrier_next_generation, 0);
    require(synfinsnitrickInitializeState(env->t), "failed to initialize synfin-sni flow state");
}

static void destroyEnv(test_env_t *env)
{
    testWorkerBindWID(0);
    for (uint32_t i = 0; i < timed_message_count; ++i)
    {
        if (! timed_messages[i].consumed)
        {
            cleanupTimedMessage(i);
        }
    }

    synfinsnitrickDestroyState(env->t);
    require(atomicLoadU32Relaxed(&env->lines[0]->allocation_refs) == 1 &&
                atomicLoadU32Relaxed(&env->lines[1]->allocation_refs) == 1,
            "synfin-sni leaked a line reference");
    twfChainDestroy(env->t->chain);
    tunnelDestroy(env->t->prev);
    tunnelDestroy(env->sink);
    tunnelDestroy(env->t);

    workerMessagesDestroy(&env->workers[0]);
    workerMessagesDestroy(&env->workers[1]);
    mutexDestroy(&env->workers[0].control_mutex);
    mutexDestroy(&env->workers[1].control_mutex);
    wloopDestroy(&env->loops[0]);
    wloopDestroy(&env->loops[1]);
    testWorkerRegistryRestore(&g_test_worker_registry);

    GSTATE.workers_count                  = 0;
    GSTATE.shortcut_buffer_pools          = NULL;
    GSTATE.shortcut_loops                 = NULL;
    GSTATE.shortcut_wios_pools            = NULL;
    GSTATE.masterpool_buffer_pools_large  = NULL;
    GSTATE.masterpool_buffer_pools_small  = NULL;
    GSTATE.masterpool_buffer_pools_medium = NULL;

    GSTATE.masterpool_messages = NULL;
    bufferpoolDestroy(env->buffer_pools[0]);
    bufferpoolDestroy(env->buffer_pools[1]);
    threadsafegenericpoolDestroy(env->wios_pools[0]);
    threadsafegenericpoolDestroy(env->wios_pools[1]);
    masterpoolMakeEmpty(env->large_master);
    masterpoolMakeEmpty(env->small_master);
    masterpoolMakeEmpty(env->medium_master);
    masterpoolMakeEmpty(env->splice_master);
    masterpoolMakeEmpty(env->messages_master);
    masterpoolMakeEmpty(env->wios_master);
    masterpoolDestroy(env->large_master);
    masterpoolDestroy(env->small_master);
    masterpoolDestroy(env->medium_master);
    masterpoolDestroy(env->splice_master);
    masterpoolDestroy(env->messages_master);
    masterpoolDestroy(env->wios_master);
}

static void testGeneratedRandomChecksumsRemainUnrequested(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);
    ipmanipulator_tstate_t *state               = tunnelGetState(env.t);
    state->trick_synfin_sni_random_syn_checksum = true;
    state->trick_synfin_sni_random_fin_checksum = true;
    state->trick_synfin_sni_syn_ttl             = -1;
    state->trick_synfin_sni_fin_ttl             = -1;
    state->trick_synfin_sni_fake_ttl            = -1;

    uint8_t hello[72] = {0x16, 0x03, 0x03, 0x00, 67, 0x01, 0x00, 0x00, 63, 0x03, 0x03};
    hello[44]         = 0;
    hello[45]         = 2;
    hello[46]         = 0;
    hello[47]         = 0x2f;
    hello[48]         = 1;
    hello[49]         = 0;
    hello[50]         = 0;
    hello[51]         = 20;
    hello[52]         = 0;
    hello[53]         = 0;
    hello[54]         = 0;
    hello[55]         = 16;
    hello[56]         = 0;
    hello[57]         = 14;
    hello[58]         = 0;
    hello[59]         = 0;
    hello[60]         = 11;
    memoryCopy(hello + 61, "example.com", 11);
    char hostname[]                   = "fixture.test";
    state->trick_synfin_sni_value     = hostname;
    state->trick_synfin_sni_value_len = sizeof(hostname) - 1;
    node_t *child                     = &state->internal_tls_client_node;
    child->instance                   = tunnelCreate(child, 0, 0);
    require(child->instance != NULL, "failed to create the TLS generator stub");
    expected_tls_child         = child;
    verify_unrequested_outputs = true;
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, hello, 20);
    require(captured_packet_count == 2, "generated-checksum fixture did not retain the first TLS segment");
    sendUpstream(&env, kInitialSequence + 21U, TCP_ACK | TCP_PSH, hello + 20, sizeof(hello) - 20U);
    require(captured_packet_count >= 6, "generated-checksum fixture did not emit its crafted sequence");
    for (unsigned i = 2; i < captured_packet_count; ++i)
        require(! captured_packets[i].checksum_requested, "generated output did not preserve explicit false intent");
    verify_unrequested_outputs = false;
    expected_tls_child         = NULL;
    nodeDestroyChild(child);
    destroyEnv(&env);
}

static void testCompleteAndNonTlsPayloadsPassImmediately(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t complete[43];
    makeCompleteClientHello(complete);
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK | TCP_PSH, complete, sizeof(complete));
    require(captured_packet_count == 3 && timed_message_count == 0, "complete ClientHello was held or armed a timer");
    require(snapshotFlow(&env).phase == kIpManipulatorSynfinFlowPhasePassthrough,
            "complete ClientHello did not select passthrough");
    destroyEnv(&env);

    setupEnv(&env);
    warmFlow(&env);
    static const uint8_t http[] = "GET / HTTP/1.0\r\n\r\n";
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK | TCP_PSH, http, sizeof(http) - 1U);
    require(captured_packet_count == 3 && timed_message_count == 0, "non-TLS first payload was held or armed a timer");
    require(snapshotFlow(&env).phase == kIpManipulatorSynfinFlowPhasePassthrough,
            "non-TLS first payload did not select passthrough");
    destroyEnv(&env);
}

static void testFragmentedHoldCancelsOnSecondSegment(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    uint8_t second[44];
    makeFragmentedClientHelloPrefix(first);
    memorySet(second, 0x5A, sizeof(second));
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));

    flow_snapshot_t held = snapshotFlow(&env);
    require(captured_packet_count == 2 && timed_message_count == 1 && timed_messages[0].delay_ms == 50 &&
                timed_messages[0].wid == 0,
            "fragmented ClientHello did not arm a worker-local hold timer");
    require(held.phase == kIpManipulatorSynfinFlowPhaseHoldThird && held.timer_armed && held.has_held_packet &&
                held.generation != 0,
            "fragmented ClientHello hold state is incomplete");

    sendUpstream(&env, kInitialSequence + 1U + sizeof(first), TCP_ACK, second, sizeof(second));
    require(captured_packet_count == 4, "second segment did not release held and current packets");
    require(snapshotFlow(&env).phase == kIpManipulatorSynfinFlowPhasePassthrough,
            "second segment did not cancel the hold");
    fireTimedMessage(0);
    require(captured_packet_count == 4, "stale timer forwarded the canceled hold");
    destroyEnv(&env);
}

static void testCrossWorkerCompletionFailsOpenOnOwnerWorkers(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    uint8_t second[44];
    makeFragmentedClientHelloPrefix(first);
    memorySet(second, 0x5A, sizeof(second));
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));
    require(snapshotFlow(&env).has_held_packet, "cross-worker synfin fixture did not retain its first segment");

    testWorkerBindWID(1);
    env.line = env.lines[1];
    sendUpstream(&env, kInitialSequence + 1U + sizeof(first), TCP_ACK, second, sizeof(second));

    require(captured_packet_count == 3 && captured_packets[2].wid == 1,
            "cross-worker synfin completion was not forwarded on its owner worker");
    require(memoryCompare(captured_packets[2].bytes + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr),
                          second,
                          sizeof(second)) == 0,
            "cross-worker synfin completion changed the current segment");
    flow_snapshot_t flow = snapshotFlow(&env);
    require(flow.exists && flow.phase == kIpManipulatorSynfinFlowPhasePassthrough && ! flow.has_held_packet,
            "cross-worker synfin completion did not fail open");

    testWorkerBindWID(0);
    wloopProcessEvents(env.loops[0], 0);
    require(captured_packet_count == 4 && captured_packets[3].wid == 0,
            "cross-worker synfin hold was not replayed on its owner worker");
    require(memoryCompare(
                captured_packets[3].bytes + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr), first, sizeof(first)) == 0,
            "cross-worker synfin fail-open changed the held segment");

    env.line = env.lines[0];
    destroyEnv(&env);
}

static void testTimeoutFailsOpenAndPreservesPayload(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    makeFragmentedClientHelloPrefix(first);
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));
    fireTimedMessage(0);
    flow_snapshot_t flow = snapshotFlow(&env);
    require(captured_packet_count == 3, "hold timeout did not forward the retained segment");
    const uint8_t *bytes = captured_packets[2].bytes;
    require(captured_packets[2].len >= sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) &&
                GET_BE32(bytes + 12) == kClientAddress && GET_BE32(bytes + 16) == kServerAddress &&
                GET_BE16(bytes + 20) == kClientPort && GET_BE16(bytes + 22) == kServerPort,
            "timeout changed the retained packet's endpoints");
    require(flow.phase == kIpManipulatorSynfinFlowPhasePassthrough && ! flow.timer_armed && ! flow.has_held_packet,
            "hold timeout did not fail open");
    require(memoryCompare(
                captured_packets[2].bytes + sizeof(struct ip_hdr) + sizeof(struct tcp_hdr), first, sizeof(first)) == 0,
            "hold timeout changed the retained payload");

    static const uint8_t later[] = "later";
    sendUpstream(&env, kInitialSequence + 1U + sizeof(first), TCP_ACK, later, sizeof(later));
    require(captured_packet_count == 4, "post-timeout payload did not pass through");
    destroyEnv(&env);
}

static void testBypassedTargetTimeoutRecycles(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    makeFragmentedClientHelloPrefix(first);
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));
    tunnelBypassLine(env.t, env.line);
    fireTimedMessage(0);

    require(captured_packet_count == 2, "bypassed hold timeout forwarded a packet");
    require(snapshotFlow(&env).phase == kIpManipulatorSynfinFlowPhasePassthrough,
            "bypassed hold timeout did not clear the hold");
    require(atomicLoadU32Relaxed(&env.line->allocation_refs) == 1, "bypassed hold timeout leaked a line reference");
    destroyEnv(&env);
}

static void testStaleGenerationAndCleanup(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    makeFragmentedClientHelloPrefix(first);
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));
    uint64_t first_generation = snapshotFlow(&env).generation;

    sendUpstream(&env, kInitialSequence + 100U, TCP_SYN, NULL, 0);
    sendUpstream(&env, kInitialSequence + 101U, TCP_ACK, NULL, 0);
    sendUpstream(&env, kInitialSequence + 101U, TCP_ACK, first, sizeof(first));
    flow_snapshot_t replacement = snapshotFlow(&env);
    require(timed_message_count == 2 && replacement.generation != first_generation,
            "replacement hold reused its generation");

    uint32_t before_stale = captured_packet_count;
    fireTimedMessage(0);
    flow_snapshot_t after_stale = snapshotFlow(&env);
    require(captured_packet_count == before_stale && after_stale.generation == replacement.generation &&
                after_stale.phase == kIpManipulatorSynfinFlowPhaseHoldThird && after_stale.has_held_packet,
            "old-generation timer altered the replacement hold");

    require(atomicLoadU32Relaxed(&env.line->allocation_refs) == 3,
            "replacement hold and timer references are unbalanced");
    cleanupTimedMessage(1);
    require(atomicLoadU32Relaxed(&env.line->allocation_refs) == 1,
            "timer cleanup leaked the record's retained reference");
    require(snapshotFlow(&env).phase == kIpManipulatorSynfinFlowPhasePassthrough,
            "target-worker timer cleanup did not fail open");
    require(captured_packet_count == before_stale + 1U, "target-worker timer cleanup did not release the held segment");
    destroyEnv(&env);
}

static void testDroppedScheduleReleasesHold(void)
{
    test_env_t env;
    setupEnv(&env);
    warmFlow(&env);

    uint8_t first[20];
    makeFragmentedClientHelloPrefix(first);
    g_schedule_should_fail = true;
    sendUpstream(&env, kInitialSequence + 1U, TCP_ACK, first, sizeof(first));

    flow_snapshot_t flow = snapshotFlow(&env);
    require(timed_message_count == 0, "a rejected synfin hold schedule was recorded as accepted");
    require(captured_packet_count == 3, "a rejected synfin hold schedule did not release the segment");
    require(flow.phase == kIpManipulatorSynfinFlowPhasePassthrough && ! flow.timer_armed && ! flow.has_held_packet,
            "a rejected synfin hold schedule left the flow held");
    require(atomicLoadU32Relaxed(&env.line->allocation_refs) == 1,
            "rejected synfin hold scheduling leaked a line reference");
    destroyEnv(&env);
}

int main(void)
{
    testCaseSet("ipmanipulator_synfin_hold_test");
    checkSumInit();
    require(globalstateInitializeSecureRandom(), "the operating system random source is unavailable");
    require(frandGlobalInit(), "fast random initialization failed");
    frandInit();

    testCompleteAndNonTlsPayloadsPassImmediately();
    testGeneratedRandomChecksumsRemainUnrequested();
    testFragmentedHoldCancelsOnSecondSegment();
    testCrossWorkerCompletionFailsOpenOnOwnerWorkers();
    testTimeoutFailsOpenAndPreservesPayload();
    testBypassedTargetTimeoutRecycles();
    testStaleGenerationAndCleanup();
    testDroppedScheduleReleasesHold();

    frandThreadCleanup();
    frandGlobalCleanup();
    globalstateDestroySecureRandom();
    printf("ALL unit tests passed!\n");
    return 0;
}
