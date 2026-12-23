/*
 * Opt-in in-process diagnostic benchmark for WireGuardClient FIFO and worker
 * dispatch queue behavior under steady traffic and short carrier Pauses.
 *
 * Excluded from normal builds and CTest. Timings and drop counts are
 * machine-specific queue diagnostics and not pass/fail thresholds.
 *
 * Build and run from the WaterWall repository root:
 *
 *   cmake --build --preset linux --config Release --target wireguard_queue_benchmark -j6
 *   ./build/linux/tests/benchmarks/Release/wireguard_queue_benchmark [steady_ms] [warmup_ms] [cycles]
 */

#include "WireGuardClient/structure.h"

#include "../support/c/fixtures/user_runtime.h"
#include "loggers/network_logger.h"
#include "tunnel_dispatch.h"
#include "wevent.h"

enum
{
    kBenchWorkers             = 2,
    kBenchMtu                 = 1380,
    kBenchBatchSize           = 16,
    kBenchDefaultWarmupMs     = 2000,
    kBenchDefaultSteadyMs     = 10000,
    kBenchDefaultCycles       = 20,
    kBenchPauseHoldMs         = 20,
    kBenchDrainTimeoutMs      = 2000,
    kBenchBytePressurePackets = 48,
    kBenchCountControlPackets = 160,
    kBenchMediumRequestBytes  = 32U * 1024U,
    kBenchSmallPayloadBytes   = 64,
    kBenchLargePayloadBytes   = 1200,
    kBenchMaxBurstCapture     = 512,
    kBenchMaxSteadySeqTrack   = 65536
};

static uint64_t benchNowNs(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        perror("clock_gettime");
        exit(1);
    }
    return (uint64_t) ts.tv_sec * UINT64_C(1000000000) + (uint64_t) ts.tv_nsec;
}

static void benchRequire(bool condition, const char *message)
{
    if (! condition)
    {
        fprintf(stderr, "wireguard_queue_benchmark FAIL: %s\n", message);
        exit(1);
    }
}

typedef struct bench_capture_s
{
    bool     active;
    bool     track_fifo_timing;
    uint32_t expected_base;
    uint32_t expected_count;
    uint32_t expected_len;
    uint64_t total_received;
    uint64_t unique_received;
    uint64_t duplicates;
    uint64_t out_of_order;
    uint64_t corrupt;
    uint64_t verified_bytes;
    uint32_t highest_seq;
    bool     has_highest_seq;
    bool     seen[kBenchMaxBurstCapture];
    bool     fifo_admitted[kBenchMaxBurstCapture];
    bool     fifo_dequeued[kBenchMaxBurstCapture];
    uint64_t fifo_admit_ns[kBenchMaxBurstCapture];
    uint64_t fifo_dequeue_ns[kBenchMaxBurstCapture];
    uint64_t deliver_ns[kBenchMaxBurstCapture];
} bench_capture_t;

typedef struct bench_env_s
{
    master_pool_t             *large_masters[kBenchWorkers];
    master_pool_t             *medium_masters[kBenchWorkers];
    master_pool_t             *small_masters[kBenchWorkers];
    master_pool_t             *splice_masters[kBenchWorkers];
    master_pool_t             *message_master;
    master_pool_t             *wios_master;
    buffer_pool_t             *pools[kBenchWorkers + 1];
    wloop_t                   *loops[kBenchWorkers + 1];
    threadsafe_generic_pool_t *wios_pools[kBenchWorkers + 1];
    worker_t                   workers[kBenchWorkers + 1];
    node_t                     client_node;
    tunnel_t                  *client;
    tunnel_t                  *prev_sink;
    tunnel_t                  *carrier_sink;
    tunnel_chain_t            *chain;
    wireguardclient_tstate_t  *state;
    wireguard_device_t         remote;
    ip_addr_t                  carrier_src;
    sbuf_t                    *handshake_response;
    bench_capture_t            capture;
    uint16_t                   pad_left;
} bench_env_t;

static bench_env_t *g_bench;

static void pumpWorker(bench_env_t *env, wid_t wid)
{
    const wid_t previous = getWID();
    testWorkerBindWID(wid);
    for (int i = 0; i < 8; ++i)
        discard wloopProcessEvents(env->loops[wid], 0);
    if (wid == 0 && env->handshake_response != NULL)
    {
        sbuf_t *resp            = env->handshake_response;
        env->handshake_response = NULL;
        tunnelDownstreamPayload(env->client, env->state->carrier, resp);
        for (int i = 0; i < 8; ++i)
            discard wloopProcessEvents(env->loops[0], 0);
    }
    testWorkerBindWID(previous);
}

static void prevSinkPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(line, buf);
}

static void carrierSinkInit(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void carrierSinkFinish(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static void carrierSinkPayload(tunnel_t *t, line_t *line, sbuf_t *packet)
{
    discard t;
    discard line;
    wireguardCommonReceive(&g_bench->remote, packet, &g_bench->carrier_src, 51820);
}

static bool remoteOutput(void *context, sbuf_t *packet, wireguard_peer_t *peer, const ip_addr_t *ip, uint16_t port)
{
    discard context;
    discard peer;
    discard ip;
    discard port;
    if (g_bench->handshake_response != NULL)
        reuseBuffer(g_bench->handshake_response);
    g_bench->handshake_response = packet;
    return true;
}

static uint32_t readBe32(const uint8_t *p)
{
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}

static void writeBe32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint8_t expectedBytePattern(uint32_t seq, uint32_t offset)
{
    return (uint8_t) ((seq * 131U + offset * 17U + 0x5AU) & 0xFFU);
}

static sbuf_t *makeInnerPayload(buffer_pool_t *pool, size_t tier_request, uint16_t pad_left, uint32_t seq,
                                uint32_t packet_len)
{
    benchRequire(packet_len >= 24 && packet_len <= UINT16_MAX, "invalid benchmark inner packet length");
    sbuf_t *buf =
        tier_request == 0 ? bufferpoolGetSmallBuffer(pool) : bufferpoolGetBestFit(pool, tier_request, pad_left);
    benchRequire(sbufGetWritableCapacity(buf) >= packet_len && sbufGetHeadroom(buf) >= pad_left,
                 "benchmark buffer geometry insufficient");
    sbufSetLength(buf, packet_len);
    uint8_t *p = sbufGetMutablePtr(buf);
    memoryZero(p, 20);
    p[0]  = 0x45;
    p[2]  = (uint8_t) (packet_len >> 8);
    p[3]  = (uint8_t) packet_len;
    p[8]  = 64;
    p[9]  = 253; /* IPv4 experimental protocol; carries sequence + deterministic pattern without checksum overhead. */
    p[12] = 10;
    p[13] = 1;
    p[15] = 1;
    p[16] = 10;
    p[17] = 1;
    p[19] = 2;
    writeBe32(p + 20, seq);
    for (uint32_t i = 24; i < packet_len; ++i)
        p[i] = expectedBytePattern(seq, i);
    return buf;
}

static bool extractBenchPacketSeq(const sbuf_t *packet, uint32_t *seq_out)
{
    if (packet == NULL || sbufGetLength(packet) < 24)
        return false;
    const uint8_t *p = sbufGetRawPtr(packet);
    if (p[0] != 0x45 || p[9] != 253)
        return false;
    *seq_out = readBe32(p + 20);
    return true;
}

void wireguardQueueBenchOnFifoAdmit(const sbuf_t *packet);
void wireguardQueueBenchOnFifoDequeue(const sbuf_t *packet);
void wireguardQueueBenchOnFifoRestore(const sbuf_t *packet);

void wireguardQueueBenchOnFifoAdmit(const sbuf_t *packet)
{
    if (g_bench == NULL || ! g_bench->capture.active || ! g_bench->capture.track_fifo_timing)
        return;
    bench_capture_t *cap = &g_bench->capture;
    uint32_t         seq = 0;
    if (! extractBenchPacketSeq(packet, &seq) || seq < cap->expected_base)
        return;
    const uint32_t idx = seq - cap->expected_base;
    if (idx < cap->expected_count && idx < ARRAY_SIZE(cap->fifo_admit_ns))
    {
        cap->fifo_admit_ns[idx] = benchNowNs();
        cap->fifo_admitted[idx] = true;
        cap->fifo_dequeued[idx] = false;
    }
}

void wireguardQueueBenchOnFifoDequeue(const sbuf_t *packet)
{
    if (g_bench == NULL || ! g_bench->capture.active || ! g_bench->capture.track_fifo_timing)
        return;
    bench_capture_t *cap = &g_bench->capture;
    uint32_t         seq = 0;
    if (! extractBenchPacketSeq(packet, &seq) || seq < cap->expected_base)
        return;
    const uint32_t idx = seq - cap->expected_base;
    if (idx < cap->expected_count && idx < ARRAY_SIZE(cap->fifo_dequeue_ns))
    {
        cap->fifo_dequeue_ns[idx] = benchNowNs();
        cap->fifo_dequeued[idx]   = true;
    }
}

void wireguardQueueBenchOnFifoRestore(const sbuf_t *packet)
{
    if (g_bench == NULL || ! g_bench->capture.active || ! g_bench->capture.track_fifo_timing)
        return;
    bench_capture_t *cap = &g_bench->capture;
    uint32_t         seq = 0;
    if (! extractBenchPacketSeq(packet, &seq) || seq < cap->expected_base)
        return;
    const uint32_t idx = seq - cap->expected_base;
    if (idx < cap->expected_count && idx < ARRAY_SIZE(cap->fifo_dequeued))
        cap->fifo_dequeued[idx] = false;
}

static void resetCapture(bench_capture_t *cap, uint32_t expected_base, uint32_t expected_count, uint32_t expected_len,
                         bool track_fifo_timing)
{
    benchRequire(expected_count > 0 && expected_count <= ARRAY_SIZE(cap->seen),
                 "benchmark capture batch exceeds bounded tracking window");
    cap->active            = true;
    cap->track_fifo_timing = track_fifo_timing;
    cap->expected_base     = expected_base;
    cap->expected_count    = expected_count;
    cap->expected_len      = expected_len;
    cap->total_received    = 0;
    cap->unique_received   = 0;
    cap->duplicates        = 0;
    cap->out_of_order      = 0;
    cap->corrupt           = 0;
    cap->verified_bytes    = 0;
    cap->highest_seq       = 0;
    cap->has_highest_seq   = false;
    memoryZero(cap->seen, sizeof(cap->seen[0]) * expected_count);
    if (track_fifo_timing)
    {
        memoryZero(cap->fifo_admitted, sizeof(cap->fifo_admitted[0]) * expected_count);
        memoryZero(cap->fifo_dequeued, sizeof(cap->fifo_dequeued[0]) * expected_count);
    }
}

static void captureRecordValidPacket(bench_capture_t *cap, uint32_t seq, uint32_t len, uint64_t now)
{
    if (seq < cap->expected_base || (seq - cap->expected_base) >= cap->expected_count)
    {
        ++cap->corrupt;
        return;
    }
    const uint32_t idx = seq - cap->expected_base;
    if (cap->seen[idx])
    {
        ++cap->duplicates;
        return;
    }
    if (cap->has_highest_seq && seq < cap->highest_seq)
        ++cap->out_of_order;
    if (! cap->has_highest_seq || seq > cap->highest_seq)
    {
        cap->highest_seq     = seq;
        cap->has_highest_seq = true;
    }
    cap->seen[idx]       = true;
    cap->deliver_ns[idx] = now;
    ++cap->unique_received;
    cap->verified_bytes += len;
}

static uint32_t countCaptureMissing(const bench_capture_t *cap)
{
    uint32_t missing = 0;
    for (uint32_t i = 0; i < cap->expected_count; ++i)
    {
        if (! cap->seen[i])
            ++missing;
    }
    return missing;
}

static void verifyCaptureAccountingSelfCheck(void)
{
    bench_capture_t *cap = memoryAllocate(sizeof(*cap));

    resetCapture(cap, 100, 4, 64, false);
    captureRecordValidPacket(cap, 100, 64, 1);
    captureRecordValidPacket(cap, 101, 64, 2);
    captureRecordValidPacket(cap, 101, 64, 3);
    captureRecordValidPacket(cap, 103, 64, 4);
    benchRequire(cap->unique_received == 3 && countCaptureMissing(cap) == 1 && cap->duplicates == 1 &&
                     cap->out_of_order == 0 && cap->corrupt == 0 && cap->verified_bytes == 192,
                 "capture accounting failed duplicate + gap sequence (0, 1, 1, 3)");

    resetCapture(cap, 0, 3, 64, false);
    captureRecordValidPacket(cap, 0, 64, 1);
    captureRecordValidPacket(cap, 2, 64, 2);
    benchRequire(cap->unique_received == 2 && countCaptureMissing(cap) == 1 && cap->duplicates == 0 &&
                     cap->out_of_order == 0 && cap->corrupt == 0 && cap->verified_bytes == 128,
                 "capture accounting treated forward gap (0, 2) as reordering");

    resetCapture(cap, 0, 3, 64, false);
    captureRecordValidPacket(cap, 0, 64, 1);
    captureRecordValidPacket(cap, 2, 64, 2);
    captureRecordValidPacket(cap, 1, 64, 3);
    captureRecordValidPacket(cap, 1, 64, 4);
    benchRequire(cap->unique_received == 3 && countCaptureMissing(cap) == 0 && cap->duplicates == 1 &&
                     cap->out_of_order == 1 && cap->corrupt == 0 && cap->verified_bytes == 192,
                 "capture accounting missed true reordering + duplicate (0, 2, 1, 1)");

    memoryFree(cap);
}

static void remoteInner(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    discard          context;
    discard          peer;
    bench_capture_t *cap = &g_bench->capture;
    const uint64_t   now = benchNowNs();
    if (cap->active)
    {
        ++cap->total_received;
        const size_t len = sbufGetLength(packet);
        if (len != cap->expected_len || len < 24)
        {
            ++cap->corrupt;
            reuseBuffer(packet);
            return;
        }
        const uint8_t *p   = sbufGetRawPtr(packet);
        const uint32_t seq = readBe32(p + 20);
        bool           ok  = (p[0] == 0x45 && p[9] == 253);
        for (uint32_t i = 24; ok && i < (uint32_t) len; ++i)
        {
            if (p[i] != expectedBytePattern(seq, i))
                ok = false;
        }
        if (! ok)
        {
            ++cap->corrupt;
            reuseBuffer(packet);
            return;
        }
        captureRecordValidPacket(cap, seq, (uint32_t) len, now);
    }
    reuseBuffer(packet);
}

static void benchSetup(bench_env_t *env)
{
    memoryZero(env, sizeof(*env));
    g_bench = env;
    benchRequire(userTestRuntimeInitialize(), "runtime crypto setup failed");
    benchRequire(createNetworkLogger(NULL, false) != NULL, "logger init failed");

    GSTATE.flag_initialized      = true;
    GSTATE.ram_profile           = kRamProfileS1Memory;
    GSTATE.mtu_size              = 1500;
    GSTATE.workers               = env->workers;
    GSTATE.workers_count         = kBenchWorkers;
    GSTATE.shortcut_buffer_pools = env->pools;
    GSTATE.shortcut_loops        = env->loops;
    GSTATE.shortcut_wios_pools   = env->wios_pools;

    env->message_master = masterpoolCreateWithCapacity(64);
    workerMessagesInstallMasterPoolCallbacks(env->message_master);
    GSTATE.masterpool_messages = env->message_master;
    env->wios_master           = masterpoolCreateWithCapacity(16);

    for (wid_t wi = 0; wi < kBenchWorkers; ++wi)
    {
        env->large_masters[wi]  = masterpoolCreateWithCapacity(16);
        env->medium_masters[wi] = masterpoolCreateWithCapacity(16);
        env->small_masters[wi]  = masterpoolCreateWithCapacity(32);
        env->splice_masters[wi] = masterpoolCreateWithCapacity(8);
        env->pools[wi]          = bufferpoolCreate(env->large_masters[wi],
                                          env->medium_masters[wi],
                                          env->small_masters[wi],
                                          8,
                                          64U * 1024U,
                                          32U * 1024U,
                                          4U * 1024U,
                                          SPLICE_PAYLOAD_LIMIT,
                                          64U * 1024U);
        benchRequire(env->pools[wi] != NULL, "bufferpoolCreate failed");
        env->wios_pools[wi] =
            threadsafegenericpoolCreateWithDefaultAllocatorAndCapacity(env->wios_master, sizeof(wio_t), 8);
        benchRequire(env->wios_pools[wi] != NULL, "WIO pool creation failed");
        env->loops[wi] = wloopCreate(WLOOP_FLAG_AUTO_FREE, env->pools[wi], wi);
        benchRequire(env->loops[wi] != NULL, "worker loop creation failed");
        atomicStoreExplicit(&env->loops[wi]->status, WLOOP_STATUS_RUNNING, memory_order_release);
        env->workers[wi].wid         = wi;
        env->workers[wi].loop        = env->loops[wi];
        env->workers[wi].buffer_pool = env->pools[wi];
        env->workers[wi].wios_pool   = env->wios_pools[wi];
        mutexInit(&env->workers[wi].control_mutex);
        workerMessagesInit(&env->workers[wi]);
        benchRequire(workerMessagesOpenAdmission(&env->workers[wi]), "worker message admission failed");
    }
    testWorkerBindWID(0);

    env->client_node = nodeWireGuardClientGet();
    env->client_node.node_settings_json =
        cJSON_Parse("{\"mtu\":1380,"
                    "\"privatekey\":\"0MHoX6RogAEFxKF7c5E84tA1Qy3l9u8IzJfgcVt4B2Y=\","
                    "\"peers\":[{\"publickey\":\"GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=\","
                    "\"allowedips\":\"10.1.0.0/24\",\"endpoint\":\"127.0.0.1:51820\"}]}");
    env->client = env->client_node.createHandle(&env->client_node);
    benchRequire(env->client != NULL, "WireGuardClient creation failed");
    env->state = tunnelGetState(env->client);

    static node_t packet_node  = {.type                  = (char *) "BenchmarkPacketSource",
                                  .flags                 = kNodeFlagChainHead,
                                  .layer_group           = kNodeLayer3,
                                  .layer_group_prev_node = kNodeLayerNone,
                                  .layer_group_next_node = kNodeLayer3,
                                  .can_have_next         = true};
    static node_t carrier_node = {.type                  = (char *) "BenchmarkCarrierSink",
                                  .flags                 = kNodeFlagChainEnd,
                                  .layer_group           = kNodeLayer4,
                                  .layer_group_prev_node = kNodeLayer4Datagram,
                                  .layer_group_next_node = kNodeLayerNone,
                                  .can_have_prev         = true};
    env->prev_sink             = tunnelCreate(&packet_node, 0, 0);
    env->carrier_sink          = tunnelCreate(&carrier_node, 0, 0);
    benchRequire(env->prev_sink != NULL && env->carrier_sink != NULL, "benchmark endpoint creation failed");
    env->prev_sink->fnPayloadD    = prevSinkPayload;
    env->carrier_sink->fnInitU    = carrierSinkInit;
    env->carrier_sink->fnPayloadU = carrierSinkPayload;
    env->carrier_sink->fnFinishU  = carrierSinkFinish;

    tunnelBind(env->prev_sink, env->client);
    tunnelBind(env->client, env->carrier_sink);

    // Both worker packet lines and the client's normal carrier use the full indexed chain.
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    tunnel_t *path[] = {env->prev_sink, env->client, env->carrier_sink};
    env->chain       = tunnelchainCreate(kBenchWorkers);
    for (uint16_t i = 0; i < ARRAY_SIZE(path); ++i)
        tunnelchainInsert(env->chain, path[i]);
    benchRequire(! startupFailurePending(), "benchmark chain insertion failed");
    node_layer_solver_status_t status;
    benchRequire(nodeLayerSolveChain(env->chain, &status), status.message);
    uint32_t offset = 0;
    for (uint16_t i = 0; i < ARRAY_SIZE(path); ++i)
        path[i]->onIndex(path[i], i, &offset);
    tunnelchainFinalize(env->chain);
    benchRequire(env->chain->finalized, "benchmark chain finalization failed");
    env->pad_left = bufferpoolGetLargeBufferPadding(env->pools[0]);

    benchRequire(ipaddr_aton("192.0.2.1", &env->carrier_src), "invalid carrier IP");
    const wireguard_callbacks_t remote_cb = {.output = remoteOutput, .inner = remoteInner};
    benchRequire(wireguardCommonInit(&env->remote, "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=", NULL, remote_cb),
                 "remote peer init failed");
    env->remote.padding_mtu = kBenchMtu;
    cJSON *rpeer =
        cJSON_Parse("{\"publickey\":\"dDUfRvZSDy8jZBsB4kQflTO+iwlLbR+jgb840fumqUM=\",\"allowedips\":\"10.1.0.1/32\"}");
    size_t idx = 0;
    benchRequire(wireguardCommonAddConfiguredPeer(&env->remote, rpeer, &idx), "remote peer config failed");
    cJSON_Delete(rpeer);

    /* Establish carrier and session key once before timing. */
    env->client->onStart(env->client);
    benchRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "client startup failed");
    for (wid_t wi = 0; wi < kBenchWorkers; ++wi)
    {
        testWorkerBindWID(wi);
        tunnelNextUpstreamInit(env->prev_sink, tunnelchainGetWorkerPacketLine(env->chain, wi));
    }
    line_t *input = tunnelchainGetWorkerPacketLine(env->chain, 1);
    testWorkerBindWID(1);
    tunnelUpstreamPayload(env->client, input, makeInnerPayload(env->pools[1], 0, env->pad_left, 0, 64));
    testWorkerBindWID(0);
    pumpWorker(env, 0);
    if (env->handshake_response != NULL)
    {
        sbuf_t *resp            = env->handshake_response;
        env->handshake_response = NULL;
        tunnelDownstreamPayload(env->client, env->state->carrier, resp);
        pumpWorker(env, 0);
    }
    benchRequire(env->state->carrier != NULL && lineCanStartWork(env->state->carrier, env->carrier_sink) &&
                     wireguardCommonPeerCanSend(env->state->engine.first_peer) && env->state->pending_count == 0,
                 "client warmup failed to settle");
}

static void benchTeardown(bench_env_t *env)
{
    testWorkerBindWID(0);
    env->client->onQuiesceRequest(env->client, wwLifecycleProcessShutdown());
    for (wid_t wi = 0; wi < kBenchWorkers; ++wi)
    {
        testWorkerBindWID(wi);
        wloopBeginQuiesce(env->loops[wi]);
        tunnelDispatchQuiesce(&env->workers[wi]);
        env->client->onWorkerQuiesce(env->client, wi, wwLifecycleProcessShutdown());
        workerMessagesCleanupPending(&env->workers[wi]);
        wloopQuiesceNormalWork(env->loops[wi]);
    }
    testWorkerBindWID(0);
    env->client->onQuiesceWait(env->client, wwLifecycleProcessShutdown());
    for (wid_t wi = 0; wi < kBenchWorkers; ++wi)
    {
        testWorkerBindWID(wi);
        tunnelDispatchDrain(&env->workers[wi]);
        env->client->onWorkerStop(env->client, wi, wwLifecycleProcessShutdown());
    }
    testWorkerBindWID(0);
    env->client->onStop(env->client, wwLifecycleProcessShutdown());
    wireguardDeviceDestroy(&env->remote);
    if (env->handshake_response != NULL)
        reuseBuffer(env->handshake_response);
    env->client->onDestroy(env->client, wwLifecycleProcessShutdown());
    tunnelDestroy(env->prev_sink);
    tunnelDestroy(env->carrier_sink);
    tunnelchainDestroy(env->chain);
    cJSON_Delete(env->client_node.node_settings_json);
    memoryFree(env->client_node.type);

    for (wid_t wi = 0; wi < kBenchWorkers; ++wi)
    {
        testWorkerBindWID(wi);
        workerMessagesDestroy(&env->workers[wi]);
        wloopDestroy(&env->loops[wi]);
        threadsafegenericpoolDestroy(env->wios_pools[wi]);
        bufferpoolDestroy(env->pools[wi]);
        mutexDestroy(&env->workers[wi].control_mutex);
        masterpoolMakeEmpty(env->large_masters[wi]);
        masterpoolMakeEmpty(env->medium_masters[wi]);
        masterpoolMakeEmpty(env->small_masters[wi]);
        masterpoolMakeEmpty(env->splice_masters[wi]);
        masterpoolDestroy(env->large_masters[wi]);
        masterpoolDestroy(env->medium_masters[wi]);
        masterpoolDestroy(env->small_masters[wi]);
        masterpoolDestroy(env->splice_masters[wi]);
    }
    testWorkerUnbindWID();
    masterpoolMakeEmpty(env->message_master);
    masterpoolDestroy(env->message_master);
    masterpoolMakeEmpty(env->wios_master);
    masterpoolDestroy(env->wios_master);
    networkloggerDestroy();
    userTestRuntimeCleanup();
    GSTATE  = (ww_global_state_t) {0};
    g_bench = NULL;
}

static int compareU64(const void *a, const void *b)
{
    const uint64_t va = *(const uint64_t *) a;
    const uint64_t vb = *(const uint64_t *) b;
    return (va > vb) - (va < vb);
}

static uint64_t percentileU64(uint64_t *sorted, size_t n, unsigned pct)
{
    if (n == 0)
        return 0;
    size_t idx = ((n - 1U) * pct) / 100U;
    return sorted[idx];
}

static void runSteadyWorkload(bench_env_t *env, uint32_t packet_len, uint64_t warmup_ms, uint64_t run_ms)
{
    line_t *input = tunnelchainGetWorkerPacketLine(env->chain, 1);

    /* Warmup (unmeasured). */
    env->capture.active     = false;
    const uint64_t warm_end = benchNowNs() + warmup_ms * UINT64_C(1000000);
    uint32_t       seq      = 0;
    while (benchNowNs() < warm_end)
    {
        testWorkerBindWID(1);
        for (unsigned b = 0; b < kBenchBatchSize; ++b)
            tunnelUpstreamPayload(
                env->client, input, makeInnerPayload(env->pools[1], 0, env->pad_left, seq++, packet_len));
        testWorkerBindWID(0);
        pumpWorker(env, 0);
    }

    pumpWorker(env, 0);
    benchRequire(env->state->pending_count == 0 && env->state->pending_charge == 0 &&
                     atomicLoad(&env->state->dispatch.count) == 0 && atomicLoad(&env->state->dispatch.bytes) == 0,
                 "steady warmup left un-drained queue items");

    uint64_t       offered          = 0;
    uint64_t       unique_received  = 0;
    uint64_t       missing          = 0;
    uint64_t       duplicates       = 0;
    uint64_t       out_of_order     = 0;
    uint64_t       corrupt          = 0;
    uint64_t       verified_bytes   = 0;
    uint64_t       dispatch_refused = 0;
    unsigned       peak_disp_cnt    = 0;
    size_t         peak_disp_bytes  = 0;
    unsigned       peak_fifo_cnt    = 0;
    size_t         peak_fifo_bytes  = 0;
    const uint64_t start_ns         = benchNowNs();
    const uint64_t end_ns           = start_ns + run_ms * UINT64_C(1000000);
    seq                             = 0;

    while (benchNowNs() < end_ns)
    {
        const uint32_t batch_base = seq;
        resetCapture(&env->capture, batch_base, kBenchBatchSize, packet_len, false);
        testWorkerBindWID(1);
        for (unsigned b = 0; b < kBenchBatchSize; ++b)
        {
            const unsigned before_cnt = (unsigned) atomicLoad(&env->state->dispatch.count);
            tunnelUpstreamPayload(
                env->client, input, makeInnerPayload(env->pools[1], 0, env->pad_left, seq++, packet_len));
            ++offered;
            const unsigned after_cnt   = (unsigned) atomicLoad(&env->state->dispatch.count);
            const size_t   after_bytes = (size_t) atomicLoad(&env->state->dispatch.bytes);
            if (after_cnt == before_cnt)
                ++dispatch_refused;
            if (after_cnt > peak_disp_cnt)
                peak_disp_cnt = after_cnt;
            if (after_bytes > peak_disp_bytes)
                peak_disp_bytes = after_bytes;
        }
        testWorkerBindWID(0);
        pumpWorker(env, 0);
        if (env->state->pending_count > peak_fifo_cnt)
            peak_fifo_cnt = env->state->pending_count;
        if (env->state->pending_charge > peak_fifo_bytes)
            peak_fifo_bytes = env->state->pending_charge;
        unique_received += env->capture.unique_received;
        missing += countCaptureMissing(&env->capture);
        duplicates += env->capture.duplicates;
        out_of_order += env->capture.out_of_order;
        corrupt += env->capture.corrupt;
        verified_bytes += env->capture.verified_bytes;
    }
    env->capture.active      = false;
    const uint64_t finish_ns = benchNowNs();
    const double   elapsed_s = (double) (finish_ns - start_ns) / 1e9;
    const double   mbps      = elapsed_s > 0.0 ? ((double) verified_bytes / elapsed_s) / (1024.0 * 1024.0) : 0.0;

    benchRequire(env->state->pending_count == 0 && env->state->pending_charge == 0 &&
                     atomicLoad(&env->state->dispatch.count) == 0 && atomicLoad(&env->state->dispatch.bytes) == 0,
                 "steady workload left un-drained queue items");

    printf("workload=steady_%uB offered=%" PRIu64 " unique_rx=%" PRIu64 " missing=%" PRIu64 " dup=%" PRIu64
           " ooo=%" PRIu64 " corrupt=%" PRIu64 " disp_refused=%" PRIu64 " verified_bytes=%" PRIu64
           " elapsed_ms=%.2f mib_per_sec=%.2f"
           " fifo_delay=N/A peak_fifo=(%u,%zu) peak_dispatch=(%u,%zu)\n",
           packet_len,
           offered,
           unique_received,
           missing,
           duplicates,
           out_of_order,
           corrupt,
           dispatch_refused,
           verified_bytes,
           elapsed_s * 1000.0,
           mbps,
           peak_fifo_cnt,
           peak_fifo_bytes,
           peak_disp_cnt,
           peak_disp_bytes);
}

static void runPauseBurstWorkload(bench_env_t *env, const char *name, uint32_t cycles, uint32_t batch_packets,
                                  size_t tier_request, uint32_t packet_len)
{
    line_t *input = tunnelchainGetWorkerPacketLine(env->chain, 1);

    /* Measure actual single buffer allocation charge before timing. */
    testWorkerBindWID(1);
    sbuf_t      *probe         = makeInnerPayload(env->pools[1], tier_request, env->pad_left, 0, packet_len);
    const size_t sample_charge = sbufGetAllocationCharge(probe);
    reuseBuffer(probe);
    testWorkerBindWID(0);

    uint64_t total_offered    = 0;
    uint64_t total_unique     = 0;
    uint64_t total_missing    = 0;
    uint64_t total_dups       = 0;
    uint64_t total_ooo        = 0;
    uint64_t total_corrupt    = 0;
    uint64_t total_disp_drops = 0;
    uint64_t total_fifo_drops = 0;
    uint64_t total_verified   = 0;
    uint64_t total_elapsed_ns = 0;
    uint32_t timeouts         = 0;
    unsigned peak_fifo_cnt    = 0;
    size_t   peak_fifo_bytes  = 0;
    unsigned peak_disp_cnt    = 0;
    size_t   peak_disp_bytes  = 0;

    uint64_t *fifo_delays_ns = memoryAllocate(sizeof(uint64_t) * cycles * batch_packets);
    size_t    fifo_delay_n   = 0;
    uint64_t *drain_times_ns = memoryAllocate(sizeof(uint64_t) * cycles);
    size_t    drain_time_n   = 0;

    for (uint32_t c = 0; c < cycles; ++c)
    {
        resetCapture(&env->capture, 0, batch_packets, packet_len, true);

        testWorkerBindWID(0);
        tunnelPrevDownstreamPause(env->carrier_sink, env->state->carrier);
        const uint64_t pause_ns = benchNowNs();

        uint32_t disp_drops_in_cycle = 0;
        testWorkerBindWID(1);
        for (uint32_t seq = 0; seq < batch_packets; ++seq)
        {
            const unsigned before_cnt = (unsigned) atomicLoad(&env->state->dispatch.count);
            tunnelUpstreamPayload(
                env->client, input, makeInnerPayload(env->pools[1], tier_request, env->pad_left, seq, packet_len));
            ++total_offered;
            const unsigned after_cnt   = (unsigned) atomicLoad(&env->state->dispatch.count);
            const size_t   after_bytes = (size_t) atomicLoad(&env->state->dispatch.bytes);
            if (after_cnt == before_cnt)
                ++disp_drops_in_cycle;
            if (after_cnt > peak_disp_cnt)
                peak_disp_cnt = after_cnt;
            if (after_bytes > peak_disp_bytes)
                peak_disp_bytes = after_bytes;
        }
        total_disp_drops += disp_drops_in_cycle;

        testWorkerBindWID(0);
        pumpWorker(env, 0);
        if (env->state->pending_count > peak_fifo_cnt)
            peak_fifo_cnt = env->state->pending_count;
        if (env->state->pending_charge > peak_fifo_bytes)
            peak_fifo_bytes = env->state->pending_charge;
        const uint32_t admitted_to_client = batch_packets - disp_drops_in_cycle;
        const uint32_t fifo_kept          = env->state->pending_count;
        if (admitted_to_client > fifo_kept)
            total_fifo_drops += (admitted_to_client - fifo_kept);

        while ((benchNowNs() - pause_ns) < (uint64_t) kBenchPauseHoldMs * UINT64_C(1000000))
        {
            struct timespec req = {.tv_sec = 0, .tv_nsec = 200000};
            nanosleep(&req, NULL);
        }

        const uint64_t resume_ns = benchNowNs();
        tunnelPrevDownstreamResume(env->carrier_sink, env->state->carrier);
        pumpWorker(env, 0);

        const uint64_t deadline_ns = resume_ns + (uint64_t) kBenchDrainTimeoutMs * UINT64_C(1000000);
        while (env->state->pending_count > 0 && benchNowNs() < deadline_ns)
            pumpWorker(env, 0);
        const uint64_t drain_end_ns = benchNowNs();

        benchRequire(env->state->pending_count == 0 && env->state->pending_charge == 0 &&
                         atomicLoad(&env->state->dispatch.count) == 0 && atomicLoad(&env->state->dispatch.bytes) == 0,
                     "burst cycle failed to drain cleanly");

        total_unique += env->capture.unique_received;
        total_dups += env->capture.duplicates;
        total_ooo += env->capture.out_of_order;
        total_corrupt += env->capture.corrupt;
        total_verified += env->capture.verified_bytes;
        total_elapsed_ns += (drain_end_ns - pause_ns);

        uint64_t last_deliver_ns = resume_ns;
        for (uint32_t seq = 0; seq < batch_packets; ++seq)
        {
            if (env->capture.seen[seq])
            {
                if (env->capture.deliver_ns[seq] > last_deliver_ns)
                    last_deliver_ns = env->capture.deliver_ns[seq];
                benchRequire(env->capture.fifo_admitted[seq] && env->capture.fifo_dequeued[seq] &&
                                 env->capture.fifo_dequeue_ns[seq] >= env->capture.fifo_admit_ns[seq],
                             "delivered burst packet missed FIFO admit/dequeue timing");
                fifo_delays_ns[fifo_delay_n++] = env->capture.fifo_dequeue_ns[seq] - env->capture.fifo_admit_ns[seq];
            }
        }
        if (last_deliver_ns > deadline_ns)
            ++timeouts;
        total_missing += countCaptureMissing(&env->capture);
        drain_times_ns[drain_time_n++] = last_deliver_ns - resume_ns;
        env->capture.active            = false;
    }

    qsort(fifo_delays_ns, fifo_delay_n, sizeof(uint64_t), compareU64);
    qsort(drain_times_ns, drain_time_n, sizeof(uint64_t), compareU64);

    const double elapsed_s   = (double) total_elapsed_ns / 1e9;
    const double mbps        = elapsed_s > 0.0 ? ((double) total_verified / elapsed_s) / (1024.0 * 1024.0) : 0.0;
    const double fifo_med_ms = (double) percentileU64(fifo_delays_ns, fifo_delay_n, 50) / 1e6;
    const double fifo_p95_ms = (double) percentileU64(fifo_delays_ns, fifo_delay_n, 95) / 1e6;
    const double drain_med   = (double) percentileU64(drain_times_ns, drain_time_n, 50) / 1e6;
    const double drain_max   = (double) percentileU64(drain_times_ns, drain_time_n, 100) / 1e6;

    printf("workload=%s cycles=%u buf_charge=%zu batch_charge=%zu offered=%" PRIu64 " unique_rx=%" PRIu64
           " missing=%" PRIu64 " dup=%" PRIu64 " ooo=%" PRIu64 " corrupt=%" PRIu64 " disp_drops=%" PRIu64
           " fifo_drops=%" PRIu64 " timeouts=%u"
           " verified_bytes=%" PRIu64 " elapsed_ms=%.2f mib_per_sec=%.2f"
           " fifo_delay_med_ms=%.3f fifo_delay_p95_ms=%.3f resume_drain_med_ms=%.3f resume_drain_max_ms=%.3f"
           " peak_fifo=(%u,%zu) peak_dispatch=(%u,%zu)\n",
           name,
           cycles,
           sample_charge,
           sample_charge * batch_packets,
           total_offered,
           total_unique,
           total_missing,
           total_dups,
           total_ooo,
           total_corrupt,
           total_disp_drops,
           total_fifo_drops,
           timeouts,
           total_verified,
           elapsed_s * 1000.0,
           mbps,
           fifo_med_ms,
           fifo_p95_ms,
           drain_med,
           drain_max,
           peak_fifo_cnt,
           peak_fifo_bytes,
           peak_disp_cnt,
           peak_disp_bytes);

    memoryFree(fifo_delays_ns);
    memoryFree(drain_times_ns);
}

int main(int argc, char **argv)
{
    uint64_t steady_ms = kBenchDefaultSteadyMs;
    uint64_t warmup_ms = kBenchDefaultWarmupMs;
    uint32_t cycles    = kBenchDefaultCycles;
    if (argc > 1)
        steady_ms = (uint64_t) strtoull(argv[1], NULL, 10);
    if (argc > 2)
        warmup_ms = (uint64_t) strtoull(argv[2], NULL, 10);
    if (argc > 3)
        cycles = (uint32_t) strtoul(argv[3], NULL, 10);

    verifyCaptureAccountingSelfCheck();
    bench_env_t env;
    benchSetup(&env);

    printf("scope=in_process_queue_measurements mtu=%u client_max_packets=%u client_max_bytes=%u"
           " dispatch_max_msgs=%u dispatch_max_bytes=%u steady_ms=%" PRIu64 " warmup_ms=%" PRIu64 " cycles=%u\n",
           (unsigned) kBenchMtu,
           (unsigned) kClientPendingMaxPackets,
           (unsigned) kClientPendingMaxBytes,
           (unsigned) kWireGuardDispatchMaxMessages,
           (unsigned) kWireGuardDispatchMaxBytes,
           steady_ms,
           warmup_ms,
           cycles);

    runSteadyWorkload(&env, kBenchSmallPayloadBytes, warmup_ms, steady_ms);
    runSteadyWorkload(&env, kBenchLargePayloadBytes, warmup_ms, steady_ms);
    runPauseBurstWorkload(
        &env, "byte_pressure", cycles, kBenchBytePressurePackets, kBenchMediumRequestBytes, kBenchLargePayloadBytes);
    runPauseBurstWorkload(&env, "count_control", cycles, kBenchCountControlPackets, 0, kBenchLargePayloadBytes);

    benchTeardown(&env);
    return 0;
}
