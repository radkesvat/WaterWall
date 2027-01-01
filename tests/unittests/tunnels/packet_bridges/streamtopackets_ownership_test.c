/*
 * Covers: streamtopackets ownership; the explicit inputs, callbacks and expected results below define
 * this suite.
 * Cases: caseStartupAdmissionIsCheckedForEveryWorker, caseDestroyAcceptsAnEmptyRegistry,
 * caseDestroyRejectsResidualBorrowedRegistryLine, caseCandidateIsNotSelectable,
 * caseFirstValidLineEstablishesTheSource, caseSameSourceLinesJoinOneGeneration,
 * caseSelectionIsStableSymmetricAndPauseAware, caseMembershipChangeRemapsOnlyAffectedFlows; the driver
 * lists the remaining cases
 * CTest: waterwall.streamtopackets_ownership_unit
 * Organization: Source admission, generation replacement and rendezvous selection use one registry
 * fixture with controlled worker-message settlement. Selection and eviction cases check the same
 * borrowed-line inventory. caseConcurrentSelectionAndClose binds a second thread to worker 1.
 * The target-only barrier puts selection under the registry read lock alongside worker 0's
 * creator close. ThreadSanitizer can then detect an owner-state read by the foreign retain.
 */
/*
 * StreamToPackets active-source ownership and per-flow return-line selection.
 *
 * The tunnel is owned globally by one concrete source IP. Any number of
 * validated stream lines from that IP may be active together, return packets are
 * spread across them by rendezvous hashing over the full symmetric flow hash, and
 * a validated line from a different IP takes the whole instance over and closes
 * every old-source line on its own worker.
 *
 * The fixture publishes four real event workers so a takeover, a cross-worker
 * return write and a stale-generation drop are all reachable the way the runtime
 * reaches them.
 */
#include "StreamToPackets/interface.h"
#include "StreamToPackets/structure.h"

#include "devices/device_flow_hash.h"
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#include "fixtures/managed_lines.h"
#include "net/tunnel_flow_advanced.h"
#include "wloop_internal.h"

enum
{
    kTestWorkers         = 4,
    kTestLargeBufferSize = 8192,
    kTestSmallBufferSize = kMaxAllowedPacketLength,
    kTestPacketLength    = 40
};

// ---------------------------------------------------------------------------
// fixture
// ---------------------------------------------------------------------------

typedef struct ownership_fixture_s
{
    tos_worker_env_t env;
    twf_trace_t      trace;
    node_t           node;
    tunnel_t        *s2p;
    tunnel_t        *prev;
    tunnel_t        *next;
    tunnel_chain_t  *chain;
} ownership_fixture_t;

static ownership_fixture_t g_fixture;

static void fixtureTeardown(void);
static void pumpAllWorkers(void);

// Records the decoded packet line and executing worker: both must retain the
// stream owner. The packet line differs from the borrowed normal stream line.
static line_t  *g_last_next_line;
static wid_t    g_last_next_wid;
static uint32_t g_last_next_source;
static uint32_t g_next_payload_count;
static line_t  *g_last_prev_line;
static wid_t    g_last_prev_wid;
static uint32_t g_prev_payload_count;
static uint16_t g_last_prev_checksum;
static uint16_t g_last_packet_dest_port;
static bool     g_last_prev_checksum_requested;
static uint16_t g_last_prev_header_residual;
static bool     g_last_prev_was_pong;
static bool     g_finish_during_pong;
static uint32_t g_prev_finish_count;
static line_t  *g_last_prev_finish_line;

static input_result_t recordNextPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    g_last_next_line = l;
    g_last_next_wid  = getCurrentWorkerWID();
    // Which epoch's traffic this was: a takeover must strand the older one.
    g_last_next_source = sbufGetLength(buf) >= 16U ? GET_BE32((const uint8_t *) sbufGetRawPtr(buf) + 12) : 0;
    ++g_next_payload_count;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static input_result_t recordPrevPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t    *buf = inputTake(input);
    discard    t;
    const bool is_pong             = streamtopacketsFrameMatchesFillByte(buf, kSensitivePongByte);
    g_last_prev_line               = l;
    g_last_packet_dest_port        = sbufGetLength(buf) >= 24 ? GET_BE16(sbufGetRawPtr(buf) + 22) : 0;
    g_last_prev_wid                = getCurrentWorkerWID();
    g_last_prev_was_pong           = is_pong;
    g_last_prev_checksum_requested = sbufGetRecalculateChecksum(buf);
    g_last_prev_header_residual    = sbufGetLength(buf) >= IP_HLEN ? inet_chksum(sbufGetRawPtr(buf), IP_HLEN) : 0;
    g_last_prev_checksum = sbufGetLength(buf) >= IP_HLEN ? GET_BE16((const uint8_t *) sbufGetRawPtr(buf) + 10) : 0;
    ++g_prev_payload_count;
    lineReuseBuffer(l, buf);
    if (g_finish_during_pong && is_pong)
    {
        g_finish_during_pong = false;
        tunnelCloseFrom(t, l);
        twfRequire(! lineCanStartWork(l, t), "the owner remained open after a local close");
    }
    return kInputReady;
}

static void recordPrevFinish(tunnel_t *t, line_t *l)
{
    discard t;
    g_last_prev_finish_line = l;
    ++g_prev_finish_count;
}

static void recordPrevEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void resetObservations(void)
{
    g_last_next_line               = NULL;
    g_last_next_wid                = kInvalidWID;
    g_last_next_source             = 0;
    g_next_payload_count           = 0;
    g_last_prev_line               = NULL;
    g_last_packet_dest_port        = 0;
    g_last_prev_wid                = kInvalidWID;
    g_prev_payload_count           = 0;
    g_last_prev_checksum           = 0;
    g_last_prev_checksum_requested = false;
    g_last_prev_was_pong           = false;
    g_finish_during_pong           = false;
    g_prev_finish_count            = 0;
    g_last_prev_finish_line        = NULL;
}

// ---------------------------------------------------------------------------
// injected worker-message rejection
// ---------------------------------------------------------------------------
//
// Posting a worker message can fail for reasons other than shutdown - an
// exhausted message pool, a loop that refuses a wakeup - and the eviction path
// has to keep its "every old-source line is closed" promise across that.

static bool     g_force_queue_fails;
static uint32_t g_force_queue_failures;
static int32_t  g_force_queue_fail_at = -1;
static uint32_t g_force_queue_attempts;
static line_t  *g_finish_before_next_post;

static void closeStreamLine(line_t *line)
{
    const wid_t previous = tosSetCurrentWorker(lineGetWID(line));
    tunnelCloseFrom(g_fixture.prev, line);
    discard tosSetCurrentWorker(previous);
}

static WTHREAD_ROUTINE(finishOnCarrierOwner)
{
    line_t *line = userdata;
    workerBindCurrentThread(getWorker(lineGetWID(line)));
    tunnelCloseFrom(g_fixture.prev, line);
    workerUnbindCurrentThread();
    return 0;
}

worker_message_submit_result_e __real_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3);

worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                                             WorkerMessageCleanupCallback cleanup,
                                                                             void *arg1, void *arg2, void *arg3)
{
    const uint32_t attempt = g_force_queue_attempts++;
    if (g_force_queue_fail_at >= 0 && attempt == (uint32_t) g_force_queue_fail_at)
    {
        if (cleanup != NULL)
            cleanup(arg1, arg2, arg3, kWorkerMessageCancelEnqueueFailure);
        return kWorkerMessageSubmitRejectedCleanupRan;
    }
    return __real_sendWorkerMessageForceQueueWithCleanup(wid, cb, cleanup, arg1, arg2, arg3);
}

worker_message_submit_result_e __real_sendWorkerMessageForceQueueRetainOnRefusal(wid_t wid, WorkerMessageCallback cb,
                                                                                 WorkerMessageCleanupCallback cleanup,
                                                                                 void *arg1, void *arg2, void *arg3);
worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueRetainOnRefusal(wid_t wid, WorkerMessageCallback cb,
                                                                                 WorkerMessageCleanupCallback cleanup,
                                                                                 void *arg1, void *arg2, void *arg3);

worker_message_submit_result_e __wrap_sendWorkerMessageForceQueueRetainOnRefusal(wid_t wid, WorkerMessageCallback cb,
                                                                                 WorkerMessageCleanupCallback cleanup,
                                                                                 void *arg1, void *arg2, void *arg3)
{
    if (g_finish_before_next_post != NULL)
    {
        /* Model the owner worker finishing a detached sibling before the
         * takeover worker's next eviction submission. */
        line_t *line              = g_finish_before_next_post;
        g_finish_before_next_post = NULL;
        // The takeover's active callback root cannot drive the other
        // worker's pressure withdrawal and Finish. Give it its own root.
        wthread_t owner;
        twfRequire(threadCreate(&owner, finishOnCarrierOwner, line) == kWThreadErrorNone,
                   "failed to launch concurrent carrier Finish");
        twfRequire(threadJoin(owner) == 0, "failed to join carrier owner");
    }
    if (g_force_queue_fails)
    {
        ++g_force_queue_failures;
        return kWorkerMessageSubmitRejectedCallerRetains;
    }
    return __real_sendWorkerMessageForceQueueRetainOnRefusal(wid, cb, cleanup, arg1, arg2, arg3);
}

static line_t *lineCreateOnWorker(wid_t wid)
{
    const wid_t previous = tosSetCurrentWorker(wid);
    line_t     *line     = lineCreateForTunnel(g_fixture.prev, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    discard     tosSetCurrentWorker(previous);
    return line;
}

static void lineSetSourceIpv4(line_t *l, const char *ip)
{
    twfRequire(addresscontextSetIpAddress(lineGetSourceAddressContext(l), ip), "failed to set a test source IP");
}

static void fixtureSetup(void)
{
    memoryZero(&g_fixture, sizeof(g_fixture));
    resetObservations();
    g_force_queue_fail_at     = -1;
    g_force_queue_attempts    = 0;
    g_finish_before_next_post = NULL;

    tosWorkerEnvSetup(&g_fixture.env, kTestWorkers, kTestLargeBufferSize, kTestSmallBufferSize);

    g_fixture.node = nodeStreamToPacketsGet();
    g_fixture.s2p  = g_fixture.node.createHandle(&g_fixture.node);
    twfRequire(g_fixture.s2p != NULL, "failed to create the StreamToPackets tunnel");
    twfRequire(g_fixture.s2p->separate_input_lines && ! g_fixture.s2p->required_input_downstream &&
                   g_fixture.s2p->required_input_upstream == kMaxAllowedPacketLength,
               "StreamToPackets must gather one IPv4 frame only on the carrier input");

    g_fixture.prev = twfCreatePrevTunnel(&g_fixture.trace);
    g_fixture.next = twfCreateNextTunnel(&g_fixture.trace);
    tunnelBind(g_fixture.prev, g_fixture.s2p);
    tunnelBind(g_fixture.s2p, g_fixture.next);

    g_fixture.next->fnPayloadU = recordNextPayload;
    g_fixture.prev->fnPayloadD = recordPrevPayload;
    g_fixture.prev->fnFinishD  = recordPrevFinish;
    g_fixture.prev->fnEstD     = recordPrevEst;

    tunnel_t *path[] = {g_fixture.prev, g_fixture.s2p, g_fixture.next};
    g_fixture.chain  = twfChainCreateForWorkers(path, 3, true, kTestWorkers);
}

static void streamToPacketsStartupRefusal(uint32_t failure_position)
{
    fixtureSetup();
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    g_force_queue_fail_at = (int32_t) failure_position;
    g_fixture.s2p->onPrepare(g_fixture.s2p);
    const ww_startup_result_t result = wwStartupContextEnd(&startup);
    twfRequire(! wwStartupSucceeded(result), "StreamToPackets did not propagate the startup admission failure");
    twfRequireEqualU32(g_force_queue_attempts, failure_position + 1U, "preparation continued after a refused Init");
    twfRequireEqualU32((uint32_t) result.exit_code, 1, "StreamToPackets propagated the wrong startup status");
    fixtureTeardown();
}

static void caseStartupAdmissionIsCheckedForEveryWorker(void)
{
    const char *failure_modes[] = {"deque-growth", "wakeup-post"};
    for (uint32_t mode = 0; mode < ARRAY_SIZE(failure_modes); ++mode)
    {
        for (uint32_t position = 0; position < kTestWorkers; ++position)
        {
            char test_name[160];
            snprintf(test_name,
                     sizeof(test_name),
                     "StreamToPackets packet Init %s refusal at worker %u fails startup",
                     failure_modes[mode],
                     (unsigned int) position);
            twfSetCase(test_name);
            streamToPacketsStartupRefusal(position);
        }
    }

    twfSetCase("StreamToPackets admits every packet Init before deferred execution");
    fixtureSetup();
    ww_startup_context_t startup = {0};
    wwStartupContextBegin(&startup);
    g_fixture.s2p->onPrepare(g_fixture.s2p);
    twfRequire(! startupFailurePending(), "StreamToPackets reported failure after admitting every packet Init");
    twfRequireEqualU32(
        g_force_queue_attempts, kTestWorkers, "StreamToPackets did not admit exactly one packet Init per worker");
    g_fixture.s2p->onStart(g_fixture.s2p);
    twfRequire(wwStartupSucceeded(wwStartupContextEnd(&startup)), "StreamToPackets failed during startup");
    twfRequireEqualU32(g_force_queue_attempts, kTestWorkers, "starting producers duplicated packet Init");
    twfRequireEqualU32(g_fixture.trace.next_init, 0, "StreamToPackets ran a queued packet Init during startup");
    pumpAllWorkers();
    twfRequireEqualU32(
        g_fixture.trace.next_init, kTestWorkers, "StreamToPackets omitted or duplicated a worker packet Init");
    fixtureTeardown();
}

static void fixtureTeardown(void)
{
    for (wid_t wi = 0; wi < kTestWorkers; ++wi)
    {
        const wid_t previous = tosSetCurrentWorker(wi);
        workerMessagesCloseAdmission(getWorker(wi));
        workerMessagesCleanupPending(getWorker(wi));
        discard tosSetCurrentWorker(previous);
    }
    twfRequire(masterpoolGetCheckedOut(g_fixture.chain->masterpool_line_pool) == kTestWorkers,
               "the bridge retained normal carriers");
    if (g_fixture.s2p != NULL)
    {
        g_fixture.s2p->onDestroy(g_fixture.s2p, wwLifecycleProcessShutdown());
        g_fixture.s2p = NULL;
    }

    memoryFree(g_fixture.node.type);
    tunnelchainDestroy(g_fixture.chain);
    tunnelDestroy(g_fixture.next);
    tunnelDestroy(g_fixture.prev);
    tosWorkerEnvTeardown(&g_fixture.env);
}

// ---------------------------------------------------------------------------
// synthetic packets
// ---------------------------------------------------------------------------

static void buildIpv4(uint8_t *raw, uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    memoryZero(raw, kTestPacketLength);

    struct ip_hdr *ip = (struct ip_hdr *) raw;
    IPH_VHL_SET(ip, 4, IP_HLEN / 4);
    IPH_LEN_SET(ip, lwip_htons((uint16_t) kTestPacketLength));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, IP_PROTO_TCP);
    PUT_BE32(raw + 12, src);
    PUT_BE32(raw + 16, dst);
    PUT_BE16(raw + 20, src_port);
    PUT_BE16(raw + 22, dst_port);
}

static uint64_t flowHashOf(uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    uint8_t  raw[kTestPacketLength];
    uint64_t hash = 0;

    buildIpv4(raw, src, src_port, dst, dst_port);
    twfRequire(deviceFlowAffinityHash(raw, sizeof(raw), &hash), "the test packet was not hashable");
    return hash;
}

// Pushes one complete IPv4 packet into a stream line the way a transport would.
static void feedPacket(line_t *stream_line, uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(stream_line));

    twfRequire(sbufGetWritableCapacity(buf) >= kTestPacketLength, "the test buffer is too small");
    sbufSetLength(buf, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(buf), src, src_port, dst, dst_port);

    tunnelNextUpstreamPayload(g_fixture.prev, stream_line, buf);
}

static void buildHeartbeat(uint8_t *raw, uint8_t fill_byte)
{
    memoryZero(raw, IP_HLEN);

    struct ip_hdr *ip = (struct ip_hdr *) raw;
    IPH_VHL_SET(ip, 4, IP_HLEN / 4);
    IPH_LEN_SET(ip, lwip_htons((uint16_t) kHeartbeatPacketSize));
    IPH_TTL_SET(ip, 64);
    IPH_PROTO_SET(ip, kHeartbeatProtocol);
    memorySet(raw + IP_HLEN, fill_byte, kSensitivePayloadSize);
}

/*
 * Builds a heartbeat-shaped frame with @p fill_byte as its payload. The ping
 * fill byte is protocol proof and must be able to establish or take over a
 * source; any other fill byte is just an ordinary packet.
 */
static void feedHeartbeat(line_t *stream_line, uint8_t fill_byte)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(stream_line));

    twfRequire(sbufGetWritableCapacity(buf) >= kHeartbeatPacketSize, "the test buffer is too small");
    sbufSetLength(buf, kHeartbeatPacketSize);
    buildHeartbeat(sbufGetMutablePtr(buf), fill_byte);

    tunnelNextUpstreamPayload(g_fixture.prev, stream_line, buf);
}

static void feedGarbage(line_t *stream_line)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(stream_line));

    // Version nibble zero can never begin an IPv4 packet, so the parser
    // re-synchronizes past it and nothing is ever validated.
    sbufSetLength(buf, 64);
    memoryZero(sbufGetMutablePtr(buf), 64);

    tunnelNextUpstreamPayload(g_fixture.prev, stream_line, buf);
}

// Delivers one return packet to the packet line of its own flow worker.
static void feedReturnPacket(uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    uint8_t  packet[kTestPacketLength];
    uint32_t worker_hash;
    buildIpv4(packet, src, src_port, dst, dst_port);
    twfRequire(deviceFlowWorkerHash(packet, sizeof(packet), &worker_hash), "return packet was not worker-hashable");
    const wid_t wid         = (wid_t) (worker_hash % kTestWorkers);
    line_t     *packet_line = g_fixture.chain->packet_lines[wid];
    const wid_t previous    = tosSetCurrentWorker(wid);
    sbuf_t     *buf         = bufferpoolGetSmallBuffer(lineGetBufferPool(packet_line));

    twfRequire(sbufGetWritableCapacity(buf) >= kTestPacketLength, "the test buffer is too small");
    sbufSetLength(buf, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(buf), src, src_port, dst, dst_port);

    tunnelPrevDownstreamPayload(g_fixture.next, packet_line, buf);
    discard tosSetCurrentWorker(previous);
}

static void pumpAllWorkers(void)
{
    for (wid_t wi = 0; wi < kTestWorkers; ++wi)
    {
        tosPumpWorker(&g_fixture.env, wi);
    }
}

static line_t *openStreamLine(const char *source_ip, wid_t wid)
{
    line_t     *l        = lineCreateOnWorker(wid);
    const wid_t previous = tosSetCurrentWorker(wid);

    lineSetSourceIpv4(l, source_ip);
    tunnelNextUpstreamInit(g_fixture.prev, l);
    discard tosSetCurrentWorker(previous);
    return l;
}

// ---------------------------------------------------------------------------
// Tunnel destruction owns only an empty registry, never packet-line state
// ---------------------------------------------------------------------------

static void packetFinishBody(void *argument)
{
    discard argument;
    fixtureSetup();
    tunnelPrevDownstreamFinish(g_fixture.next, g_fixture.chain->packet_lines[0]);
}

static void casePacketFinishAborts(void)
{
    twfSetCase("a packet terminal cannot retire the StreamToPackets carrier registry");
    tosResetProcessApi(true);
    tosRequireChildExit("the invalid packet Finish", packetFinishBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static void caseDestroyAcceptsAnEmptyRegistry(void)
{
    twfSetCase("StreamToPackets Destroy accepts an empty borrowed-line registry");
    tosResetProcessApi(true);
    fixtureSetup();

    streamtopacketsTunnelDestroy(g_fixture.s2p, wwLifecycleProcessShutdown());
    g_fixture.s2p = NULL;

    for (wid_t wid = 0; wid < kTestWorkers; ++wid)
    {
        twfRequire(lineIsAlive(g_fixture.chain->packet_lines[wid]),
                   "Destroy must not release a chain-owned packet line");
    }

    fixtureTeardown();
    tosRequireNoProcessApiCall();
}

static void residualRegistryDestroyBody(void *argument)
{
    discard argument;

    fixtureSetup();
    discard openStreamLine("10.0.0.1", 1);

    /* This deliberately bypasses the source-owner drain so the terminal
     * registry invariant, rather than a normal Finish, is exercised. */
    streamtopacketsTunnelDestroy(g_fixture.s2p, wwLifecycleProcessShutdown());
}

static void caseDestroyRejectsResidualBorrowedRegistryLine(void)
{
    twfSetCase("StreamToPackets Destroy rejects a residual borrowed-line registry entry");
    tosResetProcessApi(true);
    tosRequireChildExit(
        "the residual borrowed-line registry entry", residualRegistryDestroyBody, NULL, kTosChildDirectAbort);
    tosResetProcessApi(true);
}

static bool lineIsTracked(const line_t *l)
{
    const streamtopackets_lstate_t *ls = lineGetState((line_t *) (uintptr_t) l, g_fixture.s2p);

    return ls->tracked;
}

static bool lineIsActive(const line_t *l)
{
    const streamtopackets_lstate_t *ls = lineGetState((line_t *) (uintptr_t) l, g_fixture.s2p);

    return ls->active;
}

static uint64_t lineGeneration(const line_t *l)
{
    const streamtopackets_lstate_t *ls = lineGetState((line_t *) (uintptr_t) l, g_fixture.s2p);

    return ls->source_generation;
}

// Drives one validated packet through a stream line on that line's own worker.
static void validateLine(line_t *l, uint16_t src_port)
{
    const wid_t previous = tosSetCurrentWorker(lineGetWID(l));

    feedPacket(l, 0x0A000001U, src_port, 0xC0000201U, 443);
    discard tosSetCurrentWorker(previous);
    pumpAllWorkers();
}

// A transport tuple's hash worker, used to prove decoder placement is independent
// of the stateful consumer's later affinity decision.
static wid_t flowWorkerOf(uint32_t src, uint16_t src_port, uint32_t dst, uint16_t dst_port)
{
    uint8_t  packet[kTestPacketLength];
    uint32_t worker_hash;
    buildIpv4(packet, src, src_port, dst, dst_port);
    twfRequire(deviceFlowWorkerHash(packet, sizeof(packet), &worker_hash), "inner packet was not worker-hashable");
    return (wid_t) (worker_hash % kTestWorkers);
}

/*
 * Finds a source port whose inner flow belongs to @p wanted, so a test can name
 * the same-worker and cross-worker cases instead of hoping for them.
 */
static uint16_t sourcePortForFlowWorker(uint32_t src, uint32_t dst, wid_t wanted)
{
    for (uint32_t port = 40000; port < 45000U; ++port)
    {
        if (flowWorkerOf(src, (uint16_t) port, dst, 443) == wanted)
        {
            return (uint16_t) port;
        }
    }

    twfRequire(false, "no test flow maps to the requested worker");
    return 0;
}

// ---------------------------------------------------------------------------
// candidates, promotion and multi-line join
// ---------------------------------------------------------------------------

static void caseDroppedPacketConsumesChecksumRequest(void)
{
    twfSetCase("streamtopackets drops oversized packets and failed checksum repairs");
    tosResetProcessApi(true);
    fixtureSetup();
    const uint16_t port        = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    line_t        *stream_line = openStreamLine("10.0.0.1", 0);
    validateLine(stream_line, port);
    resetObservations();
    line_t *packet_line = g_fixture.chain->packet_lines[0];

    sbuf_t *oversized = bufferpoolGetLargeBuffer(lineGetBufferPool(packet_line));
    sbufSetLength(oversized, kMaxAllowedPacketLength + 1);
    memoryZero(sbufGetMutablePtr(oversized), sbufGetLength(oversized));
    sbufSetRecalculateChecksum(oversized, true);
    tunnelPrevDownstreamPayload(g_fixture.next, packet_line, oversized);
    twfRequireEqualU32(g_prev_payload_count, 0, "the oversized packet was forwarded");

    // The TCP data offset is zero. The packet can be framed and hashed
    // but cannot carry the requested transport checksum repair.
    sbuf_t *unrepairable = bufferpoolGetSmallBuffer(lineGetBufferPool(packet_line));
    sbufSetLength(unrepairable, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(unrepairable), 0xC0000201U, 443, 0x0A000001U, port);
    sbufSetRecalculateChecksum(unrepairable, true);
    tunnelPrevDownstreamPayload(g_fixture.next, packet_line, unrepairable);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 0, "a failed checksum repair reached the return carrier");

    sbuf_t *next = bufferpoolGetSmallBuffer(lineGetBufferPool(packet_line));
    sbufSetLength(next, kTestPacketLength);
    uint8_t *raw = sbufGetMutablePtr(next);
    buildIpv4(raw, 0xC0000201U, 443, 0x0A000001U, port);
    raw[32] = 0x50;
    PUT_BE16(raw + 10, 0x1234);
    tunnelPrevDownstreamPayload(g_fixture.next, packet_line, next);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the next packet was not forwarded");
    twfRequire(! g_last_prev_checksum_requested, "packet request entered the serialized stream");
    twfRequire(g_last_prev_checksum == 0x1234,
               "a dropped packet's checksum request modified the next unflagged packet");

    sbuf_t *marked = bufferpoolGetSmallBuffer(lineGetBufferPool(packet_line));
    sbufSetLength(marked, kTestPacketLength);
    raw = sbufGetMutablePtr(marked);
    buildIpv4(raw, 0xC0000201U, 443, 0x0A000001U, port);
    raw[32] = 0x50;
    PUT_BE16(raw + 10, 0x1234);
    sbufSetRecalculateChecksum(marked, true);
    tunnelPrevDownstreamPayload(g_fixture.next, packet_line, marked);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 2, "the marked packet was not forwarded");
    twfRequire(! g_last_prev_checksum_requested && g_last_prev_header_residual == 0,
               "checksum repair was not complete before stream serialization");

    closeStreamLine(stream_line);
    fixtureTeardown();
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
}

static void caseDelayedReturnPressureAndClose(void)
{
    twfSetCase("selected writes retain their carrier and respect later Pause and retirement");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t *carrier = lineCreateOnWorker(0);
    lineSetSourceIpv4(carrier, "10.0.0.1");
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(carrier), kAddressContextTransportUdp);
    carrier->routing_context.peer_source_port = 31999;
    tunnelNextUpstreamInit(g_fixture.prev, carrier);
    const uint16_t local   = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    const uint16_t foreign = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 1);
    validateLine(carrier, local);
    resetObservations();

    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, local);
    const streamtopackets_lstate_t *ls = lineGetState(carrier, g_fixture.s2p);
    twfRequire(g_prev_payload_count == 0 && bufferqueueGetEntryCount(&ls->writer.pending) == 1,
               "a same-worker return bypassed its generation check");
    tunnelHoldPressure(g_fixture.prev, carrier, false);
    pumpAllWorkers();
    twfRequire(g_prev_payload_count == 0 && bufferqueueGetEntryCount(&ls->writer.pending) == 0,
               "an earlier selection ignored current pressure");
    tunnelReleaseDownstreamInput(g_fixture.prev, carrier);

    for (unsigned i = 0; i < 2; ++i)
    {
        const uint16_t port = i == 0 ? local : foreign;
        feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
        pumpAllWorkers();
        twfRequire(g_prev_payload_count == i + 1 && g_last_prev_line == carrier && g_last_packet_dest_port == port,
                   "the selected write lost its carrier or the packet endpoint");
    }

    streamtopackets_tstate_t *ts = tunnelGetState(g_fixture.s2p);
    ts->sensitive_mode           = true;
    tunnelHoldDownstreamInput(g_fixture.prev, carrier);
    // Let the reader gate park the Ping before parser admission.
    for (unsigned i = 0; i < 2; ++i)
        feedPacket(carrier, 0x0A000001U, local, 0xC0000201U, 443);
    twfRequire(tunnelInputGated(g_fixture.s2p, carrier, true), "loaded carrier reader did not gate the next input");
    feedHeartbeat(carrier, kSensitivePingByte);
    twfRequire(linePayloadParked(carrier, true), "the Ping reached the parser before earlier reads drained");
    pumpAllWorkers();
    twfRequire(! tunnelPayloadPending(carrier, false) && ! wloopDeferPending(&ls->read_input.wake) &&
                   ls->read_input.ready != NULL,
               "Pong left the parser or polled a blocked carrier");
    tunnelReleaseDownstreamInput(g_fixture.prev, carrier);
    pumpAllWorkers();
    twfRequire(g_last_prev_was_pong && g_last_prev_line == carrier &&
                   carrier->routing_context.peer_source_port == 31999,
               "a delayed heartbeat did not reply on its input carrier");

    resetObservations();
    lineRef(carrier);
    // Select before the receiver closes its gate. New selections
    // already see that gate as pressure and cannot use this carrier.
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, local);
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, foreign);
    tunnelHoldDownstreamInput(g_fixture.prev, carrier);
    feedHeartbeat(carrier, kSensitivePingByte);
    pumpAllWorkers();
    twfRequire(tunnelNotifyPending(g_fixture.s2p, carrier, false, kNotifyGateOpen) &&
                   bufferqueueGetEntryCount(&ls->writer.pending) && ls->read_input.ready &&
                   ! tunnelWakePending(&ls->writer.wake) && ! wloopDeferPending(&ls->read_input.wake),
               "blocked carrier did not hold both the selected returns and Pong");
    closeStreamLine(carrier);
    pumpAllWorkers();
    twfRequire(g_prev_payload_count == 0 && g_prev_finish_count == 0, "a late write revived a retired carrier");
    twfReleaseObservedLine(carrier);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

typedef enum
{
    kEofBeforeReturn,
    kCloseBlockedReturn,
    kReleaseBlockedReturn
} return_action_t;

static void casePingBehindReturn(return_action_t action)
{
    twfSetCase("a Ping behind a selected return respects carrier close and gate release");
    tosResetProcessApi(true);
    fixtureSetup();
    streamtopackets_tstate_t *ts = tunnelGetState(g_fixture.s2p);
    ts->sensitive_mode           = true;
    const uint16_t port          = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    line_t        *carrier       = openStreamLine("10.0.0.1", 0);
    validateLine(carrier, port);
    resetObservations();
    lineRef(carrier);

    // The Pong must follow the selected return while its destination is live.
    // Both later reads wait in WW while the Ping is outstanding.
    const bool blocked = action != kEofBeforeReturn;
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    if (blocked)
        tunnelHoldDownstreamInput(g_fixture.prev, carrier);
    feedHeartbeat(carrier, kSensitivePingByte);
    feedPacket(carrier, 0x0A000001U, port, 0xC0000201U, 443);
    feedPacket(carrier, 0x0A000002U, port, 0xC0000201U, 443);
    if (blocked)
        pumpAllWorkers();
    const streamtopackets_lstate_t *ls = lineGetState(carrier, g_fixture.s2p);
    twfRequire(bufferqueueGetEntryCount(&ls->writer.pending) == 1 && ls->read_input.ready &&
                   linePayloadParked(carrier, true) &&
                   tunnelNotifyPending(g_fixture.s2p, carrier, false, kNotifyGateOpen) == blocked,
               "expected a selected return, a held Ping and a parked upload");

    if (action == kEofBeforeReturn)
        tunnelCloseAfterInput(g_fixture.prev, carrier, false);
    else if (action == kCloseBlockedReturn)
        closeStreamLine(carrier);
    else
        tunnelReleaseDownstreamInput(g_fixture.prev, carrier);
    pumpAllWorkers();
    if (action == kReleaseBlockedReturn)
    {
        twfRequire(lineCanStartWork(carrier, g_fixture.s2p) && g_next_payload_count == 2 &&
                       g_last_next_source == 0x0A000002U && g_prev_payload_count == 2 && g_last_prev_was_pong,
                   "the live carrier lost a read or sent its Pong before the selected return");
        closeStreamLine(carrier);
    }
    else
    {
        // Both admitted packets need their final generation check even
        // after the Ping's return path has sealed.
        twfRequire(! lineIsAlive(carrier) && ! carrier->aborting && g_next_payload_count == 2 &&
                       g_last_next_source == 0x0A000002U,
                   "the reader did not drain both parked packets before carrier Finish");
        twfRequire(! g_prev_payload_count, "a late reply reached the closed source");
        // Local EOF runs the adapter's own Finish once after its accepted writes.
        twfRequireEqualU32(g_prev_finish_count, action == kEofBeforeReturn ? 1 : 0, "unexpected source Finish");
    }
    twfReleaseObservedLine(carrier);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void caseTakeoverCancelsUnpublishedTraffic(bool blocked)
{
    twfSetCase("a new source cancels staged decoded packets and local selected writes");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t        *old  = openStreamLine("10.0.0.1", 0);
    line_t        *next = openStreamLine("10.0.0.9", 1);
    const uint16_t port = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    lineRef(old);
    feedPacket(old, 0x0A000001U, port, 0xC0000201U, 443);
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    if (blocked)
        tunnelHoldDownstreamInput(g_fixture.prev, old);
    twfRequire(lineIsActive(old) && g_next_payload_count == 0 && g_prev_payload_count == 0,
               "a handoff ran before its owner turn");
    const streamtopackets_lstate_t *ls = lineGetState(old, g_fixture.s2p);
    if (blocked)
    {
        pumpAllWorkers();
        twfRequire(tunnelNotifyPending(g_fixture.s2p, old, false, kNotifyGateOpen) &&
                       bufferqueueGetEntryCount(&ls->writer.pending) == 1 && ! g_prev_payload_count &&
                       g_next_payload_count == 1,
                   "selected return did not park without stalling the opposite direction");
        resetObservations();
    }

    // Refuse the foreign eviction post, leaving the old carrier physically
    // present until shutdown. Epoch checks alone must suppress both handoffs.
    g_force_queue_fails  = true;
    const wid_t previous = tosSetCurrentWorker(1);
    feedPacket(next, 0x0A000009U, 41000, 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);
    g_force_queue_fails = false;
    tosRequireAcceptedRequest(1);
    if (blocked)
        tunnelReleaseDownstreamInput(g_fixture.prev, old);
    pumpAllWorkers();
    twfRequire(lineIsAlive(old) && lineIsActive(next) && g_next_payload_count == 1 &&
                   g_last_next_source == 0x0A000009U && g_prev_payload_count == 0,
               "old-generation bytes crossed the final publication boundary");
    twfRequire(! tunnelNotifyPending(g_fixture.s2p, old, false, kNotifyGateOpen) &&
                   ! bufferqueueGetEntryCount(&ls->writer.pending),
               "evicted source retained selected output after the gate opened");
    closeStreamLine(old);
    closeStreamLine(next);
    twfReleaseObservedLine(old);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
    tosResetProcessApi(true);
}

static input_result_t pauseFirstSelectedWrite(tunnel_t *t, line_t *line, input_t *input)
{
    discard recordPrevPayload(t, line, input);
    tunnelHoldPressure(t, line, false);
    const streamtopackets_lstate_t *ls = lineGetState(line, g_fixture.s2p);
    twfRequire(tunnelConsumerPaused(g_fixture.s2p, line, false) && bufferqueueGetEntryCount(&ls->writer.pending) == 2,
               "carrier pressure was not visible during the first selected write");
    return kInputReady;
}

static void casePauseDuringSelectedDrain(bool blocked)
{
    twfSetCase("selected return drain stops before a queued carrier Pause");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t        *carrier = openStreamLine("10.0.0.1", 0);
    const uint16_t port    = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    validateLine(carrier, port);
    resetObservations();
    g_fixture.prev->fnPayloadD = pauseFirstSelectedWrite;
    for (unsigned i = 0; i < 3; i++)
        feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    if (blocked)
        tunnelHoldDownstreamInput(g_fixture.prev, carrier);
    pumpAllWorkers();
    const streamtopackets_lstate_t *ls = lineGetState(carrier, g_fixture.s2p);
    if (blocked)
    {
        twfRequire(bufferqueueGetEntryCount(&ls->writer.pending) == 3 && ! tunnelWakePending(&ls->writer.wake),
                   "a blocked carrier lost selected writes or caused polling");
        tunnelReleaseDownstreamInput(g_fixture.prev, carrier);
        pumpAllWorkers();
    }
    twfRequire(g_prev_payload_count == 1 && tunnelConsumerPaused(g_fixture.s2p, carrier, false) &&
                   ! bufferqueueGetEntryCount(&ls->writer.pending),
               "selected returns escaped through queued pressure");
    g_fixture.prev->fnPayloadD = recordPrevPayload;
    tunnelReleaseDownstreamInput(g_fixture.prev, carrier);
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    pumpAllWorkers();
    twfRequire(g_prev_payload_count == 2, "carrier failed to admit new output after Resume");
    closeStreamLine(carrier);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void caseSelectedWriteChargeLimit(void)
{
    twfSetCase("a selected return with oversized storage is dropped without closing the carrier");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t        *carrier = openStreamLine("10.0.0.1", 0);
    const uint16_t port    = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    validateLine(carrier, port);
    resetObservations();
    sbuf_t *buf = twfTrackAcquired(sbufCreate(kStreamToPacketsWriteCharge));
    sbufSetLength(buf, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(buf), 0xC0000201U, 443, 0x0A000001U, port);
    tunnelPrevDownstreamPayload(g_fixture.next, g_fixture.chain->packet_lines[0], buf);
    pumpAllWorkers();
    twfRequire(g_prev_payload_count == 0 && lineCanStartWork(carrier, g_fixture.s2p),
               "an oversized allocation bypassed admission or closed the carrier");
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    pumpAllWorkers();
    twfRequire(g_prev_payload_count == 1, "the next admitted write was lost");
    closeStreamLine(carrier);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void caseCarrierTransportChoice(void)
{
    twfSetCase("carrier Init rejects missing transport and narrows a flexible offer before parsing");
    tosResetProcessApi(true);
    fixtureSetup();
    const uint8_t offers[] = {kAddressContextTransportNone,
                              kAddressContextTransportBoth,
                              kAddressContextTransportTcp,
                              kAddressContextTransportUdp};
    uint8_t       packet[kTestPacketLength];
    buildIpv4(packet, 0x0A000001U, 40000, 0xC0000201U, 443);
    for (size_t i = 0; i < ARRAY_SIZE(offers); ++i)
    {
        resetObservations();
        line_t *carrier = twfObservedLine(g_fixture.prev);
        lineSetSourceIpv4(carrier, "10.0.0.1");
        address_context_t *destination = lineGetDestinationAddressContext(carrier);
        if (offers[i])
            addresscontextSetTransportOffer(destination, offers[i]);
        tunnelNextUpstreamInit(g_fixture.prev, carrier);
        if (! offers[i])
        {
            twfRequire(! lineIsAlive(carrier) && g_prev_finish_count == 1 && g_last_prev_finish_line == carrier,
                       "an unsupported carrier was registered or refused without Finish");
            twfRequireLineStateZeroed(carrier, g_fixture.s2p, "rejected carrier retained parser state");
        }
        else
        {
            const bool tcp = offers[i] != kAddressContextTransportUdp;
            twfRequire(lineIsAlive(carrier) && lineIsTracked(carrier) &&
                           addresscontextGetTransportOffer(destination) ==
                               (tcp ? kAddressContextTransportTcp : kAddressContextTransportUdp),
                       "carrier did not publish an exact transport choice");
            // Only a TCP reader may join the two halves into a valid packet.
            for (size_t offset = 0; offset < sizeof(packet); offset += sizeof(packet) / 2)
            {
                sbuf_t *buf = bufferpoolGetSmallBuffer(lineGetBufferPool(carrier));
                sbufAppendBytesInPlace(buf, packet + offset, sizeof(packet) / 2);
                tunnelNextUpstreamPayload(g_fixture.prev, carrier, buf);
            }
            pumpAllWorkers();
            twfRequire(lineIsActive(carrier) == tcp && g_next_payload_count == (unsigned) tcp,
                       "carrier framing disagreed with the transport selected at Init");
            closeStreamLine(carrier);
        }
        twfReleaseObservedLine(carrier);
    }
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void caseCandidateIsNotSelectable(void)
{
    twfSetCase("a registered candidate cannot carry return traffic");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);

    twfRequire(lineIsTracked(a1), "upstream Init must register the line as a candidate");
    twfRequire(! lineIsActive(a1), "registration alone must not activate a line");

    const uint32_t recycles_before = twfRecycleCount();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);

    twfRequireEqualU32(g_prev_payload_count, 0, "a candidate must never receive a return packet");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the undeliverable packet must be recycled once");
    twfRequireNoLeakedBuffers();

    closeStreamLine(a1);
    fixtureTeardown();
}

static void caseFirstValidLineEstablishesTheSource(void)
{
    twfSetCase("the first validated line establishes source generation 1");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);

    const uint16_t port = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 2);
    validateLine(a1, port);

    twfRequire(lineIsActive(a1), "a validated candidate must become active");
    twfRequireEqualU32((uint32_t) lineGeneration(a1), 1, "the first epoch must be generation 1");
    twfRequireEqualU32(g_next_payload_count, 1, "the decoded packet must reach the packet chain exactly once");

    // The decoded tuple hashes to worker 2, but only the eventual packet
    // consumer may choose a flow owner. This bridge keeps stream worker 0.
    twfRequire(g_last_next_line == g_fixture.chain->packet_lines[0],
               "the decoded packet did not use its stream owner's packet line");
    twfRequireEqualU32(g_last_next_wid, 0, "the decoder changed the packet's worker");

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();

    twfRequireEqualU32(g_prev_payload_count, 1, "the return packet must reach the only active line");
    twfRequire(g_last_prev_line == a1, "the return packet went to the wrong line");
    twfRequireEqualU32(g_last_prev_wid, lineGetWID(a1), "the return packet was written on the wrong worker");
    twfRequireNoLeakedBuffers();

    closeStreamLine(a1);
    fixtureTeardown();
}

static void caseSameSourceLinesJoinOneGeneration(void)
{
    twfSetCase("several validated lines from one source share a generation");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    line_t *a2 = openStreamLine("10.0.0.1", 1);
    line_t *a3 = openStreamLine("10.0.0.1", 3);

    validateLine(a1, 40000);
    validateLine(a2, 40001);
    validateLine(a3, 40002);

    twfRequire(lineIsActive(a1) && lineIsActive(a2) && lineIsActive(a3), "every same-source line must become active");
    twfRequire(lineGeneration(a1) == 1 && lineGeneration(a2) == 1 && lineGeneration(a3) == 1,
               "a same-source join must not allocate a new generation");

    // Enough distinct flows to show the pool is really shared, not a single
    // winner: rendezvous hashing must place traffic on more than one line.
    bool seen_a1 = false;
    bool seen_a2 = false;
    bool seen_a3 = false;

    for (uint16_t flow = 0; flow < 64; ++flow)
    {
        resetObservations();
        feedReturnPacket(0xC0000201U, (uint16_t) (1000U + flow), 0x0A000001U, 443);
        pumpAllWorkers();

        twfRequireEqualU32(g_prev_payload_count, 1, "every return packet must reach exactly one active line");
        seen_a1 = seen_a1 || (g_last_prev_line == a1);
        seen_a2 = seen_a2 || (g_last_prev_line == a2);
        seen_a3 = seen_a3 || (g_last_prev_line == a3);
    }

    twfRequire(seen_a1 && seen_a2 && seen_a3, "rendezvous selection never used part of the active pool");
    twfRequireNoLeakedBuffers();

    closeStreamLine(a1);
    closeStreamLine(a2);
    closeStreamLine(a3);
    fixtureTeardown();
}

// ---------------------------------------------------------------------------
// per-flow selection properties
// ---------------------------------------------------------------------------

static void caseLocalSelectionBeforePublication(void)
{
    twfSetCase("local return selection sees pressure before registry publication");
    tosResetProcessApi(true);
    fixtureSetup();
    const uint16_t port = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 0);
    line_t        *a    = openStreamLine("10.0.0.1", 0);
    line_t        *b    = openStreamLine("10.0.0.1", 0);
    validateLine(a, port);
    validateLine(b, port);

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    pumpAllWorkers();
    line_t *winner = g_last_prev_line;
    twfRequire(winner == a || winner == b, "missing initial return carrier");
    line_t *other = winner == a ? b : a;

    // Both actions share a callback boundary with the return packet.
    // The carrier decision cannot update the registry until the boundary.
    resetObservations();
    wloopEnterOperation();
    tunnelHoldPressure(g_fixture.prev, winner, false);
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    wloopLeaveOperation(getWorkerLoop(0));
    pumpAllWorkers();
    const bool rerouted = g_prev_payload_count == 1 && g_last_prev_line == other;

    tunnelHoldPressure(g_fixture.prev, other, false);
    resetObservations();
    wloopEnterOperation();
    tunnelReleaseDownstreamInput(g_fixture.prev, winner);
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    wloopLeaveOperation(getWorkerLoop(0));
    pumpAllWorkers();
    twfRequire(rerouted, "a new local hold dropped a packet while a sibling was writable");
    twfRequire(g_prev_payload_count == 1 && g_last_prev_line == winner, "a newly writable local carrier was skipped");
    closeStreamLine(a);
    closeStreamLine(b);
    fixtureTeardown();
}

static void caseSelectionIsStableSymmetricAndPauseAware(void)
{
    twfSetCase("selection is stable, symmetric and excludes paused lines");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    line_t *a2 = openStreamLine("10.0.0.1", 2);

    validateLine(a1, 40000);
    validateLine(a2, 40001);

    // Stability: the same flow keeps its carrier while the pool is unchanged.
    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    line_t *first_choice = g_last_prev_line;
    twfRequire(first_choice != NULL, "the first return packet was not delivered");

    for (int repeat = 0; repeat < 8; ++repeat)
    {
        resetObservations();
        feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
        pumpAllWorkers();
        twfRequire(g_last_prev_line == first_choice, "one flow changed carrier while the pool was stable");
    }

    // Symmetry: the reverse tuple is the same flow, so it must select the same line.
    resetObservations();
    feedReturnPacket(0x0A000001U, 40000, 0xC0000201U, 443);
    pumpAllWorkers();
    twfRequire(g_last_prev_line == first_choice, "the reverse tuple selected a different carrier");

    // A paused line is excluded, and the flow moves to the remaining one.
    line_t     *other = (first_choice == a1) ? a2 : a1;
    const wid_t prev  = tosSetCurrentWorker(lineGetWID(first_choice));
    tunnelHoldPressure(g_fixture.prev, first_choice, false);
    tunnelHoldPressure(g_fixture.prev, first_choice, false);
    discard tosSetCurrentWorker(prev);

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "a paused carrier must not stop delivery to the rest of the pool");
    twfRequire(g_last_prev_line == other, "a paused line was still selected");

    // With every line paused the packet is dropped rather than queued globally.
    const wid_t prev_other = tosSetCurrentWorker(lineGetWID(other));
    tunnelHoldPressure(g_fixture.prev, other, false);
    discard tosSetCurrentWorker(prev_other);

    resetObservations();
    const uint32_t recycles_before = twfRecycleCount();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 0, "an all-paused pool must not deliver");
    twfRequireEqualU32(twfRecycleCount() - recycles_before, 1, "the dropped packet must be recycled once");

    // One release clears an idempotent hold.
    const wid_t prev_resume = tosSetCurrentWorker(lineGetWID(first_choice));
    tunnelReleaseDownstreamInput(g_fixture.prev, first_choice);
    discard tosSetCurrentWorker(prev_resume);

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "one release did not clear the repeated hold");
    twfRequire(g_last_prev_line == first_choice, "Resume released the wrong carrier");

    const wid_t prev_repeat_resume = tosSetCurrentWorker(lineGetWID(first_choice));
    tunnelReleaseDownstreamInput(g_fixture.prev, first_choice);
    discard     tosSetCurrentWorker(prev_repeat_resume);
    const wid_t prev_resume_other = tosSetCurrentWorker(lineGetWID(other));
    tunnelReleaseDownstreamInput(g_fixture.prev, other);
    discard tosSetCurrentWorker(prev_resume_other);

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequire(g_last_prev_line == first_choice, "resume did not restore the original rendezvous winner");
    twfRequireNoLeakedBuffers();

    closeStreamLine(a1);
    closeStreamLine(a2);
    fixtureTeardown();
}

/*
 * Rendezvous hashing's whole reason for being here: a membership change must
 * remap only the flows whose winner actually disappeared, and adding a line back
 * must leave most of the others where they were. Per-packet round-robin would
 * fail both halves.
 */
static void caseMembershipChangeRemapsOnlyAffectedFlows(void)
{
    enum
    {
        kProbeFlows = 128
    };

    twfSetCase("a membership change remaps only the flows it has to");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    line_t *a2 = openStreamLine("10.0.0.1", 1);
    line_t *a3 = openStreamLine("10.0.0.1", 2);

    validateLine(a1, 40000);
    validateLine(a2, 40001);
    validateLine(a3, 40002);

    line_t *before[kProbeFlows];

    for (uint16_t flow = 0; flow < kProbeFlows; ++flow)
    {
        streamtopackets_selected_line_t selected;

        twfRequire(streamtopacketsSelectReturnLine(
                       g_fixture.s2p, flowHashOf(0xC0000201U, (uint16_t) (2000U + flow), 0x0A000001U, 443), &selected),
                   "selection failed on a three-line pool");
        before[flow] = selected.line;
        lineUnref(selected.line);
    }

    // Removing one line may only move the flows that line was carrying.
    closeStreamLine(a2);

    uint32_t moved_from_a2 = 0;

    for (uint16_t flow = 0; flow < kProbeFlows; ++flow)
    {
        streamtopackets_selected_line_t selected;

        twfRequire(streamtopacketsSelectReturnLine(
                       g_fixture.s2p, flowHashOf(0xC0000201U, (uint16_t) (2000U + flow), 0x0A000001U, 443), &selected),
                   "selection failed after a line was removed");
        lineUnref(selected.line);

        if (before[flow] == a2)
        {
            ++moved_from_a2;
            twfRequire(selected.line != a2, "a removed line was still selected");
            continue;
        }

        twfRequire(selected.line == before[flow], "removing one line remapped an unrelated flow");
    }

    twfRequire(moved_from_a2 > 0, "the fixture never exercised the removed line");

    // Adding a line back takes over some flows, but must leave a clear majority
    // of the others on their previous winner.
    line_t *a4 = openStreamLine("10.0.0.1", 3);
    validateLine(a4, 40003);

    uint32_t kept = 0;

    for (uint16_t flow = 0; flow < kProbeFlows; ++flow)
    {
        streamtopackets_selected_line_t selected;

        twfRequire(streamtopacketsSelectReturnLine(
                       g_fixture.s2p, flowHashOf(0xC0000201U, (uint16_t) (2000U + flow), 0x0A000001U, 443), &selected),
                   "selection failed after a line was added");
        lineUnref(selected.line);

        if (before[flow] != a2 && selected.line == before[flow])
        {
            ++kept;
        }
    }

    // Three surviving carriers plus one new one: roughly a quarter of the flows
    // should move, so a simple majority staying put is a safe, stable bound.
    twfRequire(kept > (kProbeFlows - moved_from_a2) / 2, "adding one line remapped far more flows than it should");

    closeStreamLine(a1);
    closeStreamLine(a3);
    closeStreamLine(a4);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void requireRendezvousWinner(uint64_t flow, line_t *expected, uint64_t line_id)
{
    streamtopackets_selected_line_t selected;
    twfRequire(streamtopacketsSelectReturnLine(g_fixture.s2p, flow, &selected), "no return carrier selected");
    twfRequire(selected.line == expected && selected.line_id == line_id && selected.wid == lineGetWID(expected),
               "rendezvous selection changed the winning carrier");
    lineUnref(selected.line);
}

static void caseRendezvousAcrossRegistryGrowthAndRemoval(void)
{
    twfSetCase("carrier identity survives registry growth and removal of a different line");
    tosResetProcessApi(true);
    fixtureSetup();

    // Index the fixture by registration ID. For IDs 1..16 the two highest
    // scores for flow hash 0 are 4 and 5, and for hash 8 they are 16 and 13.
    line_t *lines[17] = {0};
    for (unsigned id = 1; id < ARRAY_SIZE(lines); ++id)
    {
        lines[id] = openStreamLine("10.0.0.1", (wid_t) (id % kTestWorkers));
        validateLine(lines[id], (uint16_t) (40000U + id));
    }
    requireRendezvousWinner(0, lines[4], 4);
    requireRendezvousWinner(8, lines[16], 16);

    // Removing ID 4 moves ID 16 into its slot. Both authorization and
    // pressure updates must still find the moved line on its owner worker.
    closeStreamLine(lines[4]);
    lines[4] = NULL;
    requireRendezvousWinner(0, lines[5], 5);
    const wid_t previous = tosSetCurrentWorker(lineGetWID(lines[16]));
    twfRequire(streamtopacketsAuthorizeLine(g_fixture.s2p, lines[16]) == 1, "moved carrier lost its source epoch");
    tunnelHoldPressure(g_fixture.prev, lines[16], false);
    requireRendezvousWinner(8, lines[13], 13);
    tunnelReleaseDownstreamInput(g_fixture.prev, lines[16]);
    requireRendezvousWinner(8, lines[16], 16);
    discard tosSetCurrentWorker(previous);

    for (unsigned id = 1; id < ARRAY_SIZE(lines); ++id)
        if (lines[id] != NULL)
            closeStreamLine(lines[id]);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

// ---------------------------------------------------------------------------
// takeover
// ---------------------------------------------------------------------------

static void caseInvalidSecondSourceCannotTakeOver(void)
{
    twfSetCase("malformed traffic from a second source cannot take over");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    validateLine(a1, 40000);

    line_t     *b1       = openStreamLine("10.0.0.9", 1);
    const wid_t previous = tosSetCurrentWorker(1);
    feedGarbage(b1);
    discard tosSetCurrentWorker(previous);
    pumpAllWorkers();

    twfRequire(! lineIsActive(b1), "malformed bytes must never activate a candidate");
    twfRequire(lineIsActive(a1), "malformed bytes from another source must not evict the owner");
    twfRequireEqualU32(g_prev_finish_count, 0, "a rejected takeover must not close anything");

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequire(g_last_prev_line == a1, "return traffic left the still-owning source");

    closeStreamLine(a1);
    closeStreamLine(b1);

    // Only checked after both parsers are destroyed: the rejected garbage leaves
    // a legitimate partial-header remainder buffered until then.
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

static void caseValidatedSecondSourceTakesOver(void)
{
    twfSetCase("a validated second source replaces the owner and closes every old line");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1     = openStreamLine("10.0.0.1", 0);
    line_t *a2     = openStreamLine("10.0.0.1", 2);
    line_t *a_idle = openStreamLine("10.0.0.1", 3);
    line_t *b_idle = openStreamLine("10.0.0.9", 2);
    line_t *b1     = openStreamLine("10.0.0.9", 1);

    lineRef(a1);
    lineRef(a2);
    lineRef(a_idle);
    validateLine(a1, 40000);
    validateLine(a2, 40001);

    twfRequire(lineIsActive(a1) && lineIsActive(a2), "the first source did not establish itself");
    twfRequire(lineIsTracked(a_idle) && ! lineIsActive(a_idle), "the idle line must stay a tracked candidate");

    resetObservations();

    // One valid packet from the second source is the whole takeover trigger.
    const wid_t previous = tosSetCurrentWorker(1);
    feedPacket(b1, 0x0A00000AU, 41000, 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);

    twfRequire(lineIsActive(b1), "the validated new source did not activate");
    twfRequireEqualU32((uint32_t) lineGeneration(b1), 2, "a takeover must publish a new generation");

    // An old-source line that is already inside a payload callback cannot promote
    // itself back: its registry entry was detached at the linearization point.
    const wid_t on_a1 = tosSetCurrentWorker(0);
    twfRequireEqualU32((uint32_t) streamtopacketsAuthorizeLine(g_fixture.s2p, a1),
                       0,
                       "an evicted line was allowed to authorize traffic again");
    discard tosSetCurrentWorker(on_a1);

    pumpAllWorkers();

    // Every old-source line, including the idle candidate, is closed through the
    // previous side on its own worker.
    twfRequireEqualU32(g_prev_finish_count, 3, "every old-source line and candidate must be closed exactly once");
    twfRequire(! lineIsAlive(a1) && ! lineIsAlive(a2) && ! lineIsAlive(a_idle),
               "an evicted line stayed alive after its close task ran");

    resetObservations();
    feedReturnPacket(0xC0000202U, 443, 0x0A00000AU, 41000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the new source must receive return traffic");
    twfRequire(g_last_prev_line == b1, "return traffic did not follow the new source");
    twfRequireNoLeakedBuffers();

    twfRequire(lineIsTracked(b_idle) && ! lineIsActive(b_idle), "takeover lost the new source's idle candidate");
    validateLine(b_idle, 41001);
    twfRequire(lineGeneration(b_idle) == lineGeneration(b1), "surviving candidate failed to join the new epoch");
    closeStreamLine(b_idle);
    closeStreamLine(b1);
    twfReleaseObservedLine(a1);
    twfReleaseObservedLine(a2);
    twfReleaseObservedLine(a_idle);
    fixtureTeardown();
}

static void caseNaturalFinishBetweenEvictionPosts(void)
{
    twfSetCase("natural Finish after detachment settles independently of eviction and same-address replacement");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t        *sibling  = openStreamLine("10.0.0.1", 0);
    line_t        *old      = openStreamLine("10.0.0.1", 0);
    line_t        *takeover = openStreamLine("10.0.0.9", 1);
    const uint16_t port     = sourcePortForFlowWorker(0x0A000001U, 0xC0000201U, 2);
    validateLine(sibling, 40000);
    validateLine(old, port);
    const uint64_t old_generation = lineGeneration(old);
    lineRef(sibling);
    const uint32_t live_refs = twfLineRefCount(sibling);
    lineRef(old);

    /* Only the sibling can receive the queued return. Its write runs before
     * its eviction on the owner worker, so it must check the generation. */
    const wid_t on_zero = tosSetCurrentWorker(0);
    tunnelHoldPressure(g_fixture.prev, old, false);
    discard tosSetCurrentWorker(on_zero);
    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    twfRequireEqualU32(g_prev_payload_count, 0, "the cross-worker return write did not remain queued");
    twfRequireEqualU32(
        twfLineRefCount(sibling), live_refs + 1, "the queued return write did not retain the live sibling");

    /* The older registration is posted first. While that post is in flight,
     * worker 0 naturally finishes the second line before its post. */
    g_finish_before_next_post = old;
    const wid_t on_takeover   = tosSetCurrentWorker(1);
    feedPacket(takeover, 0x0A000009U, 41000, 0xC0000202U, 443);
    discard tosSetCurrentWorker(on_takeover);
    twfRequire(g_finish_before_next_post == NULL && ! lineIsAlive(old), "the old owner did not finish during posting");
    twfRequireEqualU32(g_prev_finish_count, 0, "an eviction callback ran before the takeover returned");
    closeStreamLine(takeover);

    line_t     *replacement    = openStreamLine("10.0.0.1", 0);
    const wid_t on_replacement = tosSetCurrentWorker(0);
    feedPacket(replacement, 0x0A000001U, port, 0xC0000201U, 443);
    discard tosSetCurrentWorker(on_replacement);
    twfRequire(lineGeneration(replacement) > old_generation, "the replacement reused the retired generation");

    pumpAllWorkers();
    twfRequireEqualU32(g_prev_finish_count, 1, "eviction did not notify exactly the still-open sibling");
    twfRequire(g_last_prev_finish_line == sibling && ! lineIsAlive(sibling), "eviction did not settle the sibling");
    twfRequireEqualU32(g_prev_payload_count, 0, "an old return write reached the replacement generation");
    twfRequire(lineIsAlive(replacement) && lineIsActive(replacement), "old work retired the replacement stream");
    twfReleaseObservedLine(old);
    twfReleaseObservedLine(sibling);

    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, port);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "a fresh return write did not reach the replacement");
    twfRequire(g_last_prev_line == replacement, "a fresh return write selected the wrong stream");
    closeStreamLine(replacement);
    for (wid_t wid = 0; wid < kTestWorkers; ++wid)
    {
        twfRequire(lineIsAlive(g_fixture.chain->packet_lines[wid]), "stream retirement destroyed a packet line");
    }

    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown();
}

static void requireStaleWriteDropped(streamtopackets_selected_line_t *selected, wid_t sender)
{
    resetObservations();
    const wid_t previous = tosSetCurrentWorker(sender);
    sbuf_t     *stale    = bufferpoolGetSmallBuffer(getCurrentWorkerBufferPool());
    sbufSetLength(stale, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(stale), 0xC0000201U, 443, 0x0A000001U, 40000);

    streamtopacketsQueueSelectedWrite(g_fixture.s2p, selected, stale);
    discard tosSetCurrentWorker(previous);
    pumpAllWorkers();

    twfRequireEqualU32(g_prev_payload_count, 0, "a write from a cleared generation must not be delivered");

    /*
     * Membership rather than a recycle delta: queueing a worker message also wakes
     * the target loop, and that wakeup read borrows a pooled buffer of its own in
     * debug builds. The ledger still fails hard on a second recycle of this exact
     * buffer, and the leak check below covers the opposite mistake.
     */
    twfRequire(twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, stale),
               "the stale write did not release its buffer");
}

static void caseFinalLineFinishClearsSelection(void)
{
    twfSetCase("the last active line's finish clears selection and stales queued work");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    line_t *a2 = openStreamLine("10.0.0.1", 2);

    validateLine(a1, 40000);
    validateLine(a2, 40001);

    closeStreamLine(a1);

    // One line left: the epoch survives and still carries traffic.
    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "a surviving line must keep carrying return traffic");
    twfRequire(g_last_prev_line == a2, "return traffic did not move to the surviving line");

    /*
     * A write selected against the live pool must be rejected when the epoch ends
     * before the target worker runs it. The selection holds a reference, so the
     * allocation remains present even if the line closes. The published generation,
     * rather than storage reclamation, rejects the stale write.
     */
    streamtopackets_selected_line_t selected;
    const uint64_t                  flow = flowHashOf(0xC0000201U, 443, 0x0A000001U, 40000);
    twfRequire(streamtopacketsSelectReturnLine(g_fixture.s2p, flow, &selected), "selection failed on a live pool");
    twfRequire(selected.line == a2, "selection did not pick the only remaining line");

    lineRef(a2);
    closeStreamLine(a2);
    twfRequire(! lineIsAlive(a2), "natural Finish left the selected stream alive");

    requireStaleWriteDropped(&selected, 0);

    // Selection now finds nothing at all.
    twfRequire(! streamtopacketsSelectReturnLine(g_fixture.s2p, flow, &selected),
               "selection succeeded with no active line");

    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 0, "an ownerless tunnel must drop return traffic");
    twfRequireNoLeakedBuffers();

    twfReleaseObservedLine(a2);
    fixtureTeardown();
}

// Set before thread creation and cleared after join. Both workers leave
// the barrier before either operation has to wait for the other to finish.
static atomic_uint *g_selection_barrier;

static void awaitSelectionAndClose(void)
{
    const uint64_t deadline = getHRTimeUs() + UINT64_C(5000000);
    atomicIncExplicit(g_selection_barrier, memory_order_acq_rel);
    while (atomicLoadExplicit(g_selection_barrier, memory_order_acquire) != 2)
    {
        twfRequire(getHRTimeUs() < deadline, "timed out waiting for selection and creator close");
        YIELD_THREAD();
    }
}

void streamtopacketsBeforeRetainTestSeam(void);
void streamtopacketsBeforeRetainTestSeam(void)
{
    if (g_selection_barrier != NULL)
    {
        twfRequire(currentThreadOwnsWorker(1), "selection ran on the wrong worker");
        awaitSelectionAndClose();
    }
}

static WTHREAD_ROUTINE(selectReturnLineOnWorker)
{
    workerBindCurrentThread(getWorker(1));
    const uint64_t flow = flowHashOf(0xC0000201U, 443, 0x0A000001U, 40000);
    twfRequire(streamtopacketsSelectReturnLine(g_fixture.s2p, flow, userdata), "lost the carrier during selection");
    workerUnbindCurrentThread();
    return 0;
}

static void caseConcurrentSelectionAndClose(void)
{
    twfSetCase("a foreign selection retains the allocation while its creator retires");
    tosResetProcessApi(true);
    fixtureSetup();
    line_t *carrier = openStreamLine("10.0.0.1", 0);
    validateLine(carrier, 40000);
    const uint64_t generation = lineGeneration(carrier);
    twfRequire(generation != 0 && carrier->participant_count == 2 && lineTunnelIsAttached(carrier, g_fixture.prev) &&
                   lineTunnelIsAttached(carrier, g_fixture.s2p),
               "expected the stream creator and bridge to share one carrier");
    lineRef(carrier);

    streamtopackets_selected_line_t selected = {0};
    atomic_uint                     arrivals;
    atomic_init(&arrivals, 0);
    g_selection_barrier = &arrivals;
    wthread_t selector;
    twfRequire(threadCreate(&selector, selectReturnLineOnWorker, &selected) == kWThreadErrorNone,
               "could not start the return-line selector");
    // The creator changes the participant count before the bridge takes
    // the write lock in Finish. The selector may retain only the allocation.
    awaitSelectionAndClose();
    tunnelCloseFrom(g_fixture.prev, carrier);
    twfRequire(threadJoin(selector) == 0, "could not join the return-line selector");
    g_selection_barrier = NULL;

    twfRequire(selected.line == carrier && selected.wid == 0 && selected.generation == generation &&
                   ! lineIsAlive(carrier),
               "selection lost the retired carrier or prolonged its logical life");
    twfRequireEqualU32(twfLineRefCount(carrier), 2, "expected only selection and observation references");
    line_t *replacement = openStreamLine("10.0.0.1", 0);
    validateLine(replacement, 40000);
    twfRequire(lineGeneration(replacement) > generation, "the replacement reused the retired generation");
    requireStaleWriteDropped(&selected, 1);
    twfReleaseObservedLine(carrier);
    twfRequire(lineIsActive(replacement), "the stale write retired the replacement");
    closeStreamLine(replacement);
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    fixtureTeardown();
}

/* A takeover after authorization invalidates a token before final publication,
 * even though decoding itself no longer queues to a flow-hash worker. */
static void caseAuthorizedPacketFromAnEvictedSourceIsDropped(void)
{
    twfSetCase("a decoded packet's authorization is rechecked immediately before publication");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    line_t *b1 = openStreamLine("10.0.0.9", 1);
    validateLine(a1, 40000);
    resetObservations();

    const wid_t    previous   = tosSetCurrentWorker(0);
    const uint64_t generation = streamtopacketsAuthorizeLine(g_fixture.s2p, a1);
    twfRequire(generation != 0, "active stream did not authorize its decoded packet");
    sbuf_t *stale = bufferpoolGetSmallBuffer(lineGetBufferPool(a1));
    sbufSetLength(stale, kTestPacketLength);
    buildIpv4(sbufGetMutablePtr(stale), 0x0A000001U, 40000, 0xC0000201U, 443);

    // Another worker publishes a replacement source. Its real eviction close
    // remains queued to worker 0, as it would while that worker is decoding.
    discard tosSetCurrentWorker(1);
    feedPacket(b1, 0x0A00000AU, 41000, 0xC0000202U, 443);
    twfRequire(lineIsActive(b1), "the second source did not take over");
    twfRequireEqualU32(g_next_payload_count, 0, "generation-sensitive input bypassed the handoff");
    tosPumpWorker(&g_fixture.env, 1);
    twfRequireEqualU32(g_next_payload_count, 1, "the new owner's packet was lost");
    twfRequireEqualU32(g_last_next_source, 0x0A00000AU, "the delivered packet did not come from the new owner");

    discard tosSetCurrentWorker(0);
    streamtopacketsForwardDecodedPacket(g_fixture.s2p, a1, stale, generation);
    discard tosSetCurrentWorker(previous);
    twfRequireEqualU32(g_next_payload_count, 1, "a superseded authorization published decoded traffic");
    twfRequire(twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, stale),
               "superseded decoded packet was not recycled");
    pumpAllWorkers();
    twfRequireNoLeakedBuffers();

    closeStreamLine(b1);
    fixtureTeardown();
}

/*
 * "Every old-source line is closed" has to survive a worker message that cannot
 * be posted. When the evicted line belongs to the worker running the takeover,
 * the close is simply performed there and nothing else changes.
 */
static void caseEvictionCloseFailureIsRecoveredOnItsOwnWorker(void)
{
    twfSetCase("an eviction close that cannot be queued is performed on the takeover's own worker");
    tosResetProcessApi(true);
    fixtureSetup();

    // Both on worker 0, which is where the takeover runs.
    line_t *a1 = openStreamLine("10.0.0.1", 0);
    lineRef(a1);
    line_t *b1 = openStreamLine("10.0.0.9", 0);

    validateLine(a1, 40000);
    resetObservations();

    g_force_queue_failures = 0;
    g_force_queue_fails    = true;

    const uint16_t direct_port = sourcePortForFlowWorker(0x0A00000AU, 0xC0000202U, 0);
    const wid_t    previous    = tosSetCurrentWorker(0);
    feedPacket(b1, 0x0A00000AU, direct_port, 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);

    g_force_queue_fails = false;

    twfRequire(g_force_queue_failures > 0, "the fixture never rejected a worker message");
    twfRequire(lineIsActive(b1), "a rejected eviction close must not abandon the takeover itself");

    // Closed exactly once, through the previous side, without touching the
    // process: a locally recoverable failure is not a reason to shut anything
    // down.
    twfRequire(! lineIsAlive(a1), "an evicted line on the takeover's own worker was not closed");
    twfRequireEqualU32(g_prev_finish_count, 1, "the recoverable line must have been closed exactly once");
    twfRequire(g_last_prev_finish_line == a1, "the wrong line was closed on the caller");
    tosRequireNoProcessApiCall();

    resetObservations();
    feedReturnPacket(0xC0000202U, 443, 0x0A00000AU, direct_port);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the new owner stopped receiving return traffic");
    twfRequire(g_last_prev_line == b1, "return traffic reached a line that no longer owns the source");

    closeStreamLine(b1);
    twfReleaseObservedLine(a1);
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

/*
 * The same failure for a line on another worker has no local recovery: nothing
 * but that worker may touch its state, and the one channel to it just failed for
 * a reason that is not shutdown. Leaving an old-source connection and its parser
 * running is not an option, so this fails closed instead of degrading quietly.
 */
static void caseEvictionCloseFailureOnAnotherWorkerFailsClosed(void)
{
    twfSetCase("an eviction close that cannot be delivered to another worker fails closed");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a_remote = openStreamLine("10.0.0.1", 2);
    line_t *b1       = openStreamLine("10.0.0.9", 0);

    validateLine(a_remote, 40000);
    resetObservations();

    g_force_queue_failures = 0;
    g_force_queue_fails    = true;

    const uint16_t direct_port = sourcePortForFlowWorker(0x0A00000AU, 0xC0000202U, 0);
    const wid_t    previous    = tosSetCurrentWorker(0);
    feedPacket(b1, 0x0A00000AU, direct_port, 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);

    g_force_queue_fails = false;

    twfRequire(g_force_queue_failures > 0, "the fixture never rejected a worker message");
    tosRequireAcceptedRequest(1);

    // No local close was possible, and the line is still out of the registry, so
    // it cannot carry traffic while the shutdown it asked for runs.
    const wid_t on_remote = tosSetCurrentWorker(2);
    twfRequireEqualU32((uint32_t) streamtopacketsAuthorizeLine(g_fixture.s2p, a_remote),
                       0,
                       "a line whose close could not be delivered could still authorize traffic");
    discard tosSetCurrentWorker(on_remote);
    twfRequireEqualU32(g_prev_finish_count, 0, "no line on another worker may be closed from here");

    closeStreamLine(a_remote);
    closeStreamLine(b1);
    // The local carrier still owes its first authorized packet. Natural
    // Finish waits for publication even after the shutdown request.
    pumpAllWorkers();
    twfRequireEqualU32(g_next_payload_count, 1, "Finish lost the new source's authorized packet");
    twfRequireNoLeakedBuffers();
    fixtureTeardown();
}

// The child body for the case below; it must not return.
static void evictionCloseFailureRefusedHandoffBody(void *argument)
{
    discard argument;

    fixtureSetup();

    line_t *a_remote = openStreamLine("10.0.0.1", 2);
    line_t *b1       = openStreamLine("10.0.0.9", 0);

    validateLine(a_remote, 40000);

    g_force_queue_fails = true;

    const wid_t previous = tosSetCurrentWorker(0);
    feedPacket(b1, 0x0A00000AU, sourcePortForFlowWorker(0x0A00000AU, 0xC0000202U, 0), 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);
}

/*
 * When worker 0 will not take the orderly shutdown handoff, the fallback is the
 * hard abort. Reaching it needs its own process, because it must not return.
 */
static void caseEvictionCloseFailureAbortsWhenShutdownIsRefused(void)
{
    twfSetCase("a refused shutdown handoff after a lost eviction close hard-aborts");
    tosResetProcessApi(false);

    tosRequireChildExit(
        "the lost eviction close", evictionCloseFailureRefusedHandoffBody, NULL, kTosChildFallbackAbort);

    tosResetProcessApi(true);
}

/*
 * The quiesce request must refuse new registrations and promotions. A
 * candidate registered just before the request can still validate afterwards
 * and would otherwise queue a takeover on workers that are shutting down.
 */
static void caseStoppingRefusesPromotionButLetsOwnersDrain(void)
{
    twfSetCase("stopping refuses promotion while an established owner keeps draining");
    tosResetProcessApi(true);
    fixtureSetup();

    line_t *a1 = openStreamLine("10.0.0.1", 0);

    validateLine(a1, 40000);

    // Both registered before the request, so only the promotion rule can reject them.
    line_t *a2 = openStreamLine("10.0.0.1", 1);
    line_t *b1 = openStreamLine("10.0.0.9", 2);

    g_fixture.s2p->onQuiesceRequest(g_fixture.s2p);
    resetObservations();

    validateLine(a2, 40001);
    twfRequire(! lineIsActive(a2), "a same-source candidate was promoted after the quiesce request");

    const wid_t previous = tosSetCurrentWorker(2);
    feedPacket(b1, 0x0A00000AU, 41000, 0xC0000202U, 443);
    discard tosSetCurrentWorker(previous);
    pumpAllWorkers();

    twfRequire(! lineIsActive(b1), "a second source took ownership after the quiesce request");
    twfRequire(lineIsActive(a1), "an already-active line must keep draining while stopping");
    twfRequireEqualU32((uint32_t) lineGeneration(a1), 1, "a refused takeover must not change the generation");
    twfRequireEqualU32(g_prev_finish_count, 0, "a refused takeover must not close anything");

    // The established owner still carries return traffic while the node drains.
    resetObservations();
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "the surviving owner stopped receiving return traffic");
    twfRequire(g_last_prev_line == a1, "return traffic left the still-owning line");

    // A line arriving after the quiesce request is refused outright and closed.
    resetObservations();
    line_t     *late    = lineCreateOnWorker(3);
    const wid_t on_late = tosSetCurrentWorker(3);
    lineRef(late);
    lineSetSourceIpv4(late, "10.0.0.1");
    tunnelNextUpstreamInit(g_fixture.prev, late);
    discard tosSetCurrentWorker(on_late);

    twfRequire(! lineIsAlive(late), "a line refused after the quiesce request must be dead");
    twfRequireEqualU32(g_prev_finish_count, 1, "a refused registration must close its line");
    twfRequire(g_last_prev_finish_line == late, "the wrong line was closed after a refused registration");
    twfReleaseObservedLine(late);

    twfRequireNoLeakedBuffers();

    closeStreamLine(a1);
    closeStreamLine(a2);
    closeStreamLine(b1);
    fixtureTeardown();
}

// ---------------------------------------------------------------------------
// sensitive-mode heartbeats
// ---------------------------------------------------------------------------

/*
 * A valid heartbeat is the other kind of protocol proof, so it has to be worth
 * exactly as much as a packet: it establishes a source, it can take one over,
 * and anything that only resembles one is worth nothing.
 */
static void caseHeartbeatsEstablishAndTakeOverOwnership(void)
{
    twfSetCase("a valid heartbeat establishes and can take over a source");
    tosResetProcessApi(true);
    fixtureSetup();

    streamtopackets_tstate_t *ts = tunnelGetState(g_fixture.s2p);
    ts->sensitive_mode           = true;

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    lineRef(a1);
    line_t *b1 = openStreamLine("10.0.0.9", 1);

    // Establishment: the ping activates the candidate and is answered with a pong
    // on the same line. Control traffic never reaches the packet chain.
    resetObservations();
    const wid_t on_a1 = tosSetCurrentWorker(0);
    feedHeartbeat(a1, kSensitivePingByte);
    tosPumpWorker(&g_fixture.env, 0);
    discard tosSetCurrentWorker(on_a1);

    twfRequire(lineIsActive(a1), "a valid heartbeat did not establish the source");
    twfRequireEqualU32((uint32_t) lineGeneration(a1), 1, "the first heartbeat epoch must be generation 1");
    twfRequireEqualU32(g_prev_payload_count, 1, "a valid heartbeat was not answered with exactly one pong");
    twfRequire(g_last_prev_line == a1, "the pong went to the wrong line");
    twfRequireEqualU32(g_next_payload_count, 0, "a heartbeat must never reach the packet chain");

    // Pong is protocol control and may cross Pause without reopening return traffic.
    resetObservations();
    const wid_t on_paused_a1 = tosSetCurrentWorker(0);
    tunnelHoldPressure(g_fixture.prev, a1, false);
    feedHeartbeat(a1, kSensitivePingByte);
    tosPumpWorker(&g_fixture.env, 0);
    discard tosSetCurrentWorker(on_paused_a1);
    twfRequireEqualU32(g_prev_payload_count, 1, "Pause suppressed a sensitive-mode pong");
    twfRequire(g_last_prev_line == a1, "the paused carrier's pong went to another line");
    feedReturnPacket(0xC0000201U, 443, 0x0A000001U, 40000);
    pumpAllWorkers();
    twfRequireEqualU32(g_prev_payload_count, 1, "sending a pong released carrier pressure");
    twfRequireEqualU32(g_next_payload_count, 0, "a paused carrier's heartbeat reached the packet chain");
    const wid_t on_resumed_a1 = tosSetCurrentWorker(0);
    tunnelReleaseDownstreamInput(g_fixture.prev, a1);
    discard tosSetCurrentWorker(on_resumed_a1);

    // A heartbeat-shaped frame with the wrong fill byte is not a ping: it is just
    // an ordinary packet, so it is forwarded and never answered.
    resetObservations();
    const wid_t on_a1_again = tosSetCurrentWorker(0);
    feedHeartbeat(a1, 0xAB);
    discard tosSetCurrentWorker(on_a1_again);
    pumpAllWorkers();

    twfRequireEqualU32(g_prev_payload_count, 0, "a frame that is not a ping was answered with a pong");
    twfRequireEqualU32(g_next_payload_count, 1, "a non-ping frame was not treated as an ordinary packet");

    // Bytes that never frame prove nothing, so they neither answer nor promote.
    resetObservations();
    const wid_t on_b1 = tosSetCurrentWorker(1);
    feedGarbage(b1);
    discard tosSetCurrentWorker(on_b1);
    pumpAllWorkers();

    twfRequire(! lineIsActive(b1), "malformed bytes activated a candidate in sensitive mode");
    twfRequireEqualU32(g_prev_payload_count, 0, "malformed bytes produced a pong");
    twfRequire(lineIsActive(a1), "malformed bytes from another source evicted the owner");

    // Takeover on a heartbeat alone, with the old line closed the usual way.
    resetObservations();
    const wid_t on_b1_ping = tosSetCurrentWorker(1);
    feedHeartbeat(b1, kSensitivePingByte);
    discard tosSetCurrentWorker(on_b1_ping);
    pumpAllWorkers();

    twfRequire(lineIsActive(b1), "a valid heartbeat from a new source did not take over");
    twfRequireEqualU32((uint32_t) lineGeneration(b1), 2, "a heartbeat takeover must publish a new generation");
    twfRequire(! lineIsAlive(a1), "the old owner was not closed by a heartbeat takeover");
    twfRequireEqualU32(g_prev_finish_count, 1, "the old owner must be closed exactly once");
    twfRequireEqualU32(g_prev_payload_count, 1, "the new owner's heartbeat was not answered");
    twfRequire(g_last_prev_line == b1, "the pong went to the evicted line");

    twfRequireNoLeakedBuffers();

    closeStreamLine(b1);
    twfReleaseObservedLine(a1);
    fixtureTeardown();
}

static void caseHeartbeatOwnerCloseDuringPongClearsParser(void)
{
    twfSetCase("owner close during Pong drains the trailing packet before retirement");
    tosResetProcessApi(true);
    fixtureSetup();

    streamtopackets_tstate_t *ts = tunnelGetState(g_fixture.s2p);
    ts->sensitive_mode           = true;

    line_t *a1 = openStreamLine("10.0.0.1", 0);
    lineRef(a1);

    resetObservations();
    g_finish_during_pong = true;

    const wid_t  on_a1     = tosSetCurrentWorker(0);
    sbuf_t      *buf       = bufferpoolGetSmallBuffer(lineGetBufferPool(a1));
    const size_t total_len = (size_t) kHeartbeatPacketSize + (size_t) kTestPacketLength;
    twfRequire(sbufGetWritableCapacity(buf) >= total_len, "the test buffer is too small");
    sbufSetLength(buf, total_len);
    uint8_t *raw = sbufGetMutablePtr(buf);
    buildHeartbeat(raw, kSensitivePingByte);
    buildIpv4(raw + kHeartbeatPacketSize, 0x0A000001U, 40000, 0xC0000201U, 443);

    tunnelNextUpstreamPayload(g_fixture.prev, a1, buf);
    tosPumpWorker(&g_fixture.env, 0);
    discard tosSetCurrentWorker(on_a1);

    twfRequire(! g_finish_during_pong, "Pong receiver did not trigger upstream Finish");
    twfRequireEqualU32(g_prev_payload_count, 1, "expected exactly one Pong on prev");
    twfRequire(g_last_prev_was_pong && g_last_prev_line == a1, "prev did not receive the expected Pong");
    twfRequireEqualU32(g_next_payload_count, 1, "Finish failed to drain the packet after the Ping");
    twfRequireEqualU32(g_prev_finish_count, 0, "upstream Finish reflected toward prev");
    twfRequire(! lineIsAlive(a1), "the carrier survived its owner close");
    twfRequireLineStateZeroed(a1, g_fixture.s2p, "parser state was not kept cleared after Pong Finish");
    twfRequireEqualU32(twfLineRefCount(a1), 1, "StreamToPackets leaked a line reference across Pong Finish");

    pumpAllWorkers();
    twfRequireEqualU32(g_next_payload_count, 1, "trailing packet was repeated after Pong Finish");
    twfRequireLineStateZeroed(a1, g_fixture.s2p, "parser state revived after Pong Finish");
    twfRequireNoLeakedBuffers();

    const wid_t on_owner = tosSetCurrentWorker(0);
    twfReleaseObservedLine(a1);
    discard tosSetCurrentWorker(on_owner);

    tosRequireNoProcessApiCall();
    fixtureTeardown();
}

// ---------------------------------------------------------------------------
// anonymous peers
// ---------------------------------------------------------------------------

static void caseAnonymousLinesShareOneIdentity(void)
{
    twfSetCase("lines without a concrete source IP share the anonymous identity");
    tosResetProcessApi(true);
    fixtureSetup();

    // A directly composed in-process bridge has no peer address on either line.
    line_t *first  = lineCreateOnWorker(0);
    line_t *second = lineCreateOnWorker(1);

    const wid_t on_zero = tosSetCurrentWorker(0);
    tunnelNextUpstreamInit(g_fixture.prev, first);
    discard tosSetCurrentWorker(on_zero);

    const wid_t on_one = tosSetCurrentWorker(1);
    tunnelNextUpstreamInit(g_fixture.prev, second);
    discard tosSetCurrentWorker(on_one);

    validateLine(first, 40000);
    validateLine(second, 40001);

    twfRequire(lineIsActive(first) && lineIsActive(second), "anonymous lines must be able to coexist");
    twfRequire(lineGeneration(first) == lineGeneration(second),
               "anonymous lines must share one source identity and generation");
    twfRequireEqualU32(g_prev_finish_count, 0, "an anonymous join must not evict anything");
    twfRequireNoLeakedBuffers();

    closeStreamLine(first);
    closeStreamLine(second);
    fixtureTeardown();
}

int main(void)
{
    caseDroppedPacketConsumesChecksumRequest();
    caseStartupAdmissionIsCheckedForEveryWorker();
    casePacketFinishAborts();
    caseDestroyAcceptsAnEmptyRegistry();
    caseDestroyRejectsResidualBorrowedRegistryLine();
    caseDelayedReturnPressureAndClose();
    casePingBehindReturn(kEofBeforeReturn);
    casePingBehindReturn(kCloseBlockedReturn);
    casePingBehindReturn(kReleaseBlockedReturn);
    caseTakeoverCancelsUnpublishedTraffic(false);
    caseTakeoverCancelsUnpublishedTraffic(true);
    caseSelectedWriteChargeLimit();
    casePauseDuringSelectedDrain(false);
    casePauseDuringSelectedDrain(true);
    caseCarrierTransportChoice();
    caseCandidateIsNotSelectable();
    caseFirstValidLineEstablishesTheSource();
    caseSameSourceLinesJoinOneGeneration();
    caseSelectionIsStableSymmetricAndPauseAware();
    caseLocalSelectionBeforePublication();
    caseMembershipChangeRemapsOnlyAffectedFlows();
    caseRendezvousAcrossRegistryGrowthAndRemoval();
    caseInvalidSecondSourceCannotTakeOver();
    caseValidatedSecondSourceTakesOver();
    caseNaturalFinishBetweenEvictionPosts();
    caseAuthorizedPacketFromAnEvictedSourceIsDropped();
    caseEvictionCloseFailureIsRecoveredOnItsOwnWorker();
    caseEvictionCloseFailureOnAnotherWorkerFailsClosed();
    caseEvictionCloseFailureAbortsWhenShutdownIsRefused();
    caseStoppingRefusesPromotionButLetsOwnersDrain();
    caseHeartbeatsEstablishAndTakeOverOwnership();
    caseHeartbeatOwnerCloseDuringPongClearsParser();
    caseFinalLineFinishClearsSelection();
    caseConcurrentSelectionAndClose();
    caseAnonymousLinesShareOneIdentity();

    printf("streamtopackets_ownership_test: all cases passed\n");
    return 0;
}
