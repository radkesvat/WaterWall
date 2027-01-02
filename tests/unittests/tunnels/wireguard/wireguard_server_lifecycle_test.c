/* Real server startup rollback and central shutdown with pending dispatch and
 * all-worker retirement. Cancellation runs on both owner and foreign threads.
 * CTest: waterwall.wireguard_server_lifecycle_unit */
#include "tunnel_flow_advanced.h"
#include "wireguard_server_fixture.h"

typedef struct held_retirement_s
{
    WorkerMessageCallback        callback;
    WorkerMessageCleanupCallback cleanup;
    WorkerMessageCleanupCallback owner_cleanup;
    void                        *arg1, *arg2, *arg3;
    unsigned                     submissions, worker_count;
} held_retirement_t;
static held_retirement_t held_retirement;
static bool holdPostedJob(wid_t wid, WorkerMessageCallback callback, WorkerMessageCleanupCallback cleanup, void *arg1,
                          void *arg2, void *arg3)
{
    twfRequire(wid == 0 && cleanup != NULL && held_retirement.callback == NULL, "unexpected or repeated worker job");
    held_retirement.callback = callback;
    held_retirement.cleanup  = cleanup;
    held_retirement.arg1     = arg1;
    held_retirement.arg2     = arg2;
    held_retirement.arg3     = arg3;
    return true;
}

static bool holdRetirementCompletion(wid_t wid, WorkerMessageCallback callback, WorkerMessageCleanupCallback cleanup,
                                     void *arg1, void *arg2, void *arg3)
{
    if (++held_retirement.submissions <= held_retirement.worker_count)
    {
        held_retirement.owner_cleanup = cleanup;
        held_retirement.arg1          = arg1;
        return false;
    }
    // An owner that had live lines acknowledges only after WW has
    // completed the Abort walk. Let its cleanup continuation run too.
    if (arg1 == held_retirement.arg1 && cleanup == held_retirement.owner_cleanup)
        return false;
    twfRequire(arg1 == held_retirement.arg1, "retirement changed its completion context");
    return holdPostedJob(wid, callback, cleanup, arg1, arg2, arg3);
}
static void *cancelHeldRetirement(void *argument)
{
    discard argument;
    twfRequire(! currentThreadIsWorker(), "retirement cancellation borrowed a worker context");
    held_retirement.cleanup(
        held_retirement.arg1, held_retirement.arg2, held_retirement.arg3, kWorkerMessageCancelTeardown);
    held_retirement.cleanup = NULL;
    return NULL;
}

static void caseMissingAuthority(void)
{
    testCaseSet("WireGuardServer connection mode requires a named authority");
    wg_server_fixture_t f;
    wgServerFixtureBase(&f, 1);
    twfRequire(wgServerFixtureConstruct(&f, "") != NULL, "valid connection-mode control was rejected");
    f.server->onDestroy(f.server, wwLifecycleStartupRollback());
    f.server = f.server_node.instance = NULL;
    f.state                           = NULL;

    cJSON_DeleteItemFromObjectCaseSensitive(f.server_node.node_settings_json, "auth-client-node-name");
    twfRequire(f.server_node.createHandle(&f.server_node) == NULL, "server accepted a missing authority");
    twfRequire(wg_destroyed_server == 2 && wg_destroyed_ptc == 1 && wg_destroyed_binder == 1 &&
                   wg_destroyed_controller == 1,
               "missing authority did not roll back before constructing the connection pipeline");
    wgServerFixtureClose(&f, wwLifecycleStartupRollback());
}

static void caseConnectionSettings(uint16_t core_mtu, const char *settings, uint16_t expected_mtu, uint8_t expected_cc)
{
    testCaseSet("WireGuardServer passes the resolved MTU and TCP controller to its embedded PTC");
    wg_server_fixture_t f;
    wgServerFixtureBase(&f, 1);
    CORE_DEFAULT_MTU = core_mtu;
    twfRequire(wgServerFixtureConstruct(&f, settings) != NULL, "connection-mode construction failed");
    twfRequire(f.state->ptc_node.node_settings_json == f.server_node.node_settings_json &&
                   f.state->binding_node.node_settings_json == NULL &&
                   f.state->controller_node.node_settings_json == f.server_node.node_settings_json,
               "connection helpers lost their borrowed settings");
    const ptc_tstate_t *ptc = tunnelGetState(f.state->ptc_node.instance);
    twfRequireEqualU32(f.state->engine.padding_mtu, expected_mtu, "connection-mode padding MTU");
    twfRequireEqualU32(ptc->mtu, expected_mtu, "embedded PTC MTU");
    twfRequireEqualU32(ptc->tcp_congestion_control, expected_cc, "embedded PTC TCP controller");
    twfRequireEqualU32(CORE_DEFAULT_MTU, core_mtu, "server changed the core MTU");
    if (*settings == '\0')
        twfRequire(! cJSON_HasObjectItem(f.server_node.node_settings_json, "mtu"), "server changed shared settings");

    f.server->onDestroy(f.server, wwLifecycleStartupRollback());
    f.server = f.server_node.instance = NULL;
    f.state                           = NULL;
    wgServerFixtureClose(&f, wwLifecycleStartupRollback());
}

static void casePartialConstruction(wid_t workers, const char *settings)
{
    testCaseSet("WireGuardServer partial helper construction rollback");
    wg_server_fixture_t f;
    wgServerFixtureBase(&f, workers);
    twfRequire(wgServerFixtureConstruct(&f, settings) == NULL, "invalid helper settings did not refuse construction");
    twfRequire(wg_destroyed_server == 1 && wg_destroyed_ptc == 1 &&
                   wg_destroyed_binder == (strstr(settings, "sweep") != NULL ? 1U : 0U) &&
                   wg_destroyed_controller == (strstr(settings, "sweep") != NULL ? 1U : 0U),
               "partial construction did not destroy every constructed helper exactly once");
    wgServerFixtureClose(&f, wwLifecycleStartupRollback());
}
static void refuseServerTimer(tunnel_t *t)
{
    // Closing the loop earlier also rejects packet Init or a sibling's timer post.
    wloopBeginQuiesce(wg_fixture->env.loops[0]);
    wireguardserverTunnelOnStart(t);
}

static void caseStartupRefusal(wid_t workers, bool refuse_timer)
{
    testCaseSet(refuse_timer ? "WireGuardServer timer start rollback" : "WireGuardServer packet Init prepare rollback");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, workers, "");
    if (refuse_timer)
        f.saved_start[wgObservedIndex(f.server)] = refuseServerTimer;
    else
        workerMessagesCloseAdmission(&f.env.workers[workers - 1]);
    twfRequire(! wwStartupSucceeded(wgServerFixtureStart(&f)), "closed worker admission did not refuse startup");
    twfRequire(f.chain->started == refuse_timer, "startup failed in the wrong phase");
    twfRequire(f.state->timer == NULL, "failed server startup retained its timer");
    wgServerFixtureClose(&f, wwLifecycleStartupRollback());
}

static unsigned       packet_init_count[kTosMaxWorkers];
static bool           producer_ran[kTosMaxWorkers];
static TunnelStatusCb first_start;

static void countPacketInit(tunnel_t *t, line_t *line)
{
    const wid_t wid = getCurrentWorkerWID();
    twfRequire(line == tunnelchainGetWorkerPacketLine(t->chain, wid) && lineIsAlive(line),
               "packet-side Init did not use the current worker's live packet line");
    ++packet_init_count[wid];
}

static void observeProducer(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard     arg1;
    discard     arg2;
    discard     arg3;
    const wid_t wid = ((worker_t *) worker)->wid;
    twfRequire(packet_init_count[wid] == 1, "producer ran before packet Init");
    producer_ran[wid] = true;
}

static void startProducer(tunnel_t *t)
{
    twfRequire(wg_fixture->state->timer == NULL, "server armed its timer during prepare");
    for (wid_t wid = 0; wid < t->chain->workers_count; ++wid)
        twfRequire(sendWorkerMessageForceQueueWithCleanup(wid, observeProducer, NULL, NULL, NULL, NULL) ==
                       kWorkerMessageSubmitAccepted,
                   "producer submission failed");
    first_start(t);
}

static void casePacketInitPerWorker(wid_t workers)
{
    testCaseSet("WireGuardServer queues each packet Init before the earliest producer");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, workers, "");
    f.state->ptc_node.instance->fnInitU = countPacketInit;
    // Model a reader posting immediately from the first onStart in storage order.
    const unsigned first = wgObservedIndex(f.chain->tunnels.tuns[0]);
    first_start          = f.saved_start[first];
    f.saved_start[first] = startProducer;
    memoryZero(packet_init_count, sizeof(packet_init_count));
    memoryZero(producer_ran, sizeof(producer_ran));
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    twfRequire(f.state->timer != NULL, "server startup did not arm its timer");
    for (wid_t wid = 0; wid < workers; ++wid)
    {
        twfRequire(packet_init_count[wid] == 0, "packet-side Init ran before its worker queue was pumped");
        tosPumpWorker(&f.env, wid);
        twfRequire(packet_init_count[wid] == 1, "worker did not receive exactly one packet-side Init");
        twfRequire(producer_ran[wid], "worker did not run the producer");
    }
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void *cancelDetached(void *argument)
{
    twfRequire(! currentThreadIsWorker(), "foreign cancellation borrowed a worker identity");
    workerMessagesCleanupPendingDetached(argument, kWorkerMessageCancelTeardown);
    return NULL;
}

static sbuf_t *replyToClient(wg_server_fixture_t *f)
{
    sbuf_t  *reply = wgServerFixtureUdpPacket(f, 40002);
    uint8_t *bytes = sbufGetMutablePtr(reply);
    memoryCopy(bytes + 16, bytes + 12, 4);
    twfRequire(calcFullPacketChecksum(bytes, sbufGetLength(reply)), "inner checksum failed");
    return reply;
}

static sbuf_t *fullReplyToClient(wg_server_fixture_t *f)
{
    sbuf_t      *reply = bufferpoolGetSmallBuffer(f->env.pools[0]);
    const size_t len   = sbufGetWritableCapacity(reply);
    twfRequire(len >= 29 && len <= UINT16_MAX && sbufGetHeadroom(reply) >= sizeof(message_transport_data_t),
               "test buffer geometry invalid for full-capacity reply");
    sbufSetLength(reply, len);
    sbufWriteZeros(reply, len);
    uint8_t *bytes = sbufGetMutablePtr(reply);
    bytes[0]       = 0x45;
    PUT_BE16(bytes + 2, (uint16_t) len);
    bytes[8]  = 64;
    bytes[9]  = 17;
    bytes[12] = 10;
    bytes[13] = 50;
    bytes[15] = 5;
    memoryCopy(bytes + 16, bytes + 12, 4);
    PUT_BE16(bytes + 20, 40002);
    PUT_BE16(bytes + 22, 8000);
    PUT_BE16(bytes + 24, (uint16_t) (len - 20U));
    bytes[28] = 0x5a;
    twfRequire(calcFullPacketChecksum(bytes, len), "full-capacity inner checksum failed");
    return reply;
}

static void unexpectedDispatchRun(tunnel_t *t, sbuf_t *packet, void *argument)
{
    discard t;
    discard packet;
    discard argument;
    twfRequire(false, "refused dispatch invoked its task callback");
}

static void countDispatchRelease(void *argument)
{
    ++*(unsigned *) argument;
}

static void caseLastDispatchSlot(void)
{
    testCaseSet("WireGuardServer reverse delivery through the last free queue slot");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 2, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);

    /* Model other queued work without depending on the worker drain batch size. */
    wireguard_dispatch_t *dispatch = &f.state->dispatch;
    atomicStore(&dispatch->count, kWireGuardDispatchMaxMessages - 1);
    line_t *inner = tunnelchainGetWorkerPacketLine(f.chain, 0);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    twfRequire(atomicLoad(&dispatch->count) == kWireGuardDispatchMaxMessages, "last queue slot was refused");
    const size_t charged = (size_t) atomicLoad(&dispatch->bytes);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    twfRequire(charged != 0 && (size_t) atomicLoad(&dispatch->bytes) == charged, "full queue admitted an extra packet");
    tosPumpWorker(&f.env, 0);
    tosPumpWorker(&f.env, 1);
    twfRequire(f.client_count == 1 && atomicLoad(&dispatch->count) == kWireGuardDispatchMaxMessages - 1 &&
                   atomicLoad(&dispatch->bytes) == 0,
               "the in-place reply displaced its own carrier handoff or retained a charge");
    atomicStore(&dispatch->count, 0);
    wgServerFixtureExchange(&f);
    twfRequire(f.delivered == 1, "reply failed to reach the client exactly once");

    binding_t     *binding       = f.state->binding_head;
    const unsigned baseline_refs = atomicLoad(&binding->ingress->references);
    sbuf_t        *probe         = replyToClient(&f);
    const size_t   probe_charge  = sbufGetAllocationCharge(probe);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, probe);
    twfRequire(atomicLoad(&dispatch->count) == 1, "spare queue refused byte probe");
    const size_t job_bytes = (size_t) atomicLoad(&dispatch->bytes);
    twfRequire(job_bytes > probe_charge, "dispatch byte charge omitted private job storage");
    wgServerFixtureExchange(&f);
    twfRequire(f.delivered == 2 && atomicLoad(&dispatch->count) == 0 && (size_t) atomicLoad(&dispatch->bytes) == 0,
               "probe reply did not settle dispatch counters");

    const size_t short_base = kWireGuardDispatchMaxBytes - (job_bytes - 1U);
    atomicStore(&dispatch->bytes, short_base);
    unsigned released       = 0;
    sbuf_t  *refused_direct = replyToClient(&f);
    twfRequire(! wireguardDispatch(
                   dispatch, 0, f.server, refused_direct, &released, unexpectedDispatchRun, countDispatchRelease),
               "one-byte-short dispatch unexpectedly succeeded");
    twfRequire(released == 1 && atomicLoad(&dispatch->count) == 0 &&
                   (size_t) atomicLoad(&dispatch->bytes) == short_base &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, refused_direct),
               "refused dispatch leaked counters, buffer ownership, or argument cleanup");
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    twfRequire(atomicLoad(&dispatch->count) == 0 && (size_t) atomicLoad(&dispatch->bytes) == short_base &&
                   atomicLoad(&binding->ingress->references) == baseline_refs,
               "one-byte-short reply modified dispatch counters or ingress references");

    const size_t exact_base = kWireGuardDispatchMaxBytes - job_bytes;
    atomicStore(&dispatch->bytes, exact_base);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    twfRequire(atomicLoad(&dispatch->count) == 1 && (size_t) atomicLoad(&dispatch->bytes) == kWireGuardDispatchMaxBytes,
               "exact byte fit was refused");
    tosPumpWorker(&f.env, 0);
    twfRequire(atomicLoad(&dispatch->count) == 1 && (size_t) atomicLoad(&dispatch->bytes) == kWireGuardDispatchMaxBytes,
               "dequeue/reply handoff lost or double-charged exact-fit byte budget");
    tosPumpWorker(&f.env, 1);
    twfRequire(f.client_count == 1 && atomicLoad(&dispatch->count) == 0 &&
                   (size_t) atomicLoad(&dispatch->bytes) == exact_base,
               "worker 1 delivery leaked exact-fit byte charge");
    atomicStore(&dispatch->bytes, 0);
    wgServerFixtureExchange(&f);
    twfRequire(f.delivered == 3 && atomicLoad(&binding->ingress->references) == baseline_refs,
               "exact-fit reply failed to reach the client once");

    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, fullReplyToClient(&f));
    const size_t first_job_bytes = (size_t) atomicLoad(&dispatch->bytes);
    twfRequire(atomicLoad(&dispatch->count) == 1 && first_job_bytes > 0, "full-capacity reply initial queue failed");
    tosPumpWorker(&f.env, 0);
    const size_t grown_job_bytes = (size_t) atomicLoad(&dispatch->bytes);
    twfRequire(atomicLoad(&dispatch->count) == 1 && grown_job_bytes > first_job_bytes,
               "grown outgoing reply did not increase queued dispatch charge");
    wgServerFixtureExchange(&f);
    twfRequire(f.delivered == 4 && atomicLoad(&dispatch->count) == 0 && (size_t) atomicLoad(&dispatch->bytes) == 0 &&
                   atomicLoad(&binding->ingress->references) == baseline_refs,
               "grown outgoing reply did not deliver cleanly");

    const size_t short_grown_base = kWireGuardDispatchMaxBytes - (grown_job_bytes - 1U);
    atomicStore(&dispatch->bytes, short_grown_base);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, fullReplyToClient(&f));
    twfRequire(atomicLoad(&dispatch->count) == 1 &&
                   (size_t) atomicLoad(&dispatch->bytes) == short_grown_base + first_job_bytes,
               "first handoff with room for initial buffer was refused");
    tosPumpWorker(&f.env, 0);
    tosPumpWorker(&f.env, 1);
    twfRequire(f.client_count == 0 && f.delivered == 4 && atomicLoad(&dispatch->count) == 0 &&
                   (size_t) atomicLoad(&dispatch->bytes) == short_grown_base &&
                   atomicLoad(&binding->ingress->references) == baseline_refs,
               "refused grown second handoff leaked delivery, counters, or ingress references");
    atomicStore(&dispatch->bytes, 0);
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void holdIngressReplies(tunnel_t *adapter, line_t *carrier)
{
    tunnelHoldPressure(adapter, carrier, false);
}

static void caseLocalCarrierAdmission(void)
{
    testCaseSet("WireGuardServer checks local pressure before the worker batch publishes it");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 1, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    wgServerFixtureOpenUdp(&f);
    line_t *inner = tunnelchainGetWorkerPacketLine(f.chain, 0);

    // Both jobs run in one worker wake. The ingress decision publishes
    // the new level to foreign workers only after this batch returns.
    twfRequire(lineScheduleTask(f.ingress[0], holdIngressReplies, f.adapter, NULL) == kLineTaskSubmitAcceptedAsync,
               "could not queue carrier hold");
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    tosPumpWorker(&f.env, 0);
    twfRequire(f.client_count == 0 && atomicLoad(&f.state->dispatch.count) == 0,
               "a held local carrier admitted fresh output in the same worker batch");

    twfRequire(lineScheduleTask(f.ingress[0], tunnelReleaseDownstreamInput, f.adapter, NULL) ==
                   kLineTaskSubmitAcceptedAsync,
               "could not queue carrier release");
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, inner, replyToClient(&f));
    wgServerFixtureExchange(&f);
    twfRequire(f.delivered == 1, "an old carrier hold suppressed fresh output after release");
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void caseCarrierAdmissionAndDetach(void)
{
    testCaseSet("WireGuardServer keepalive admission and remote-worker detach");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 2, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    wgServerFixtureOpenUdp(&f);
    wireguard_peer_t *peer = f.state->engine.first_peer;
    twfRequire(peer->passive_keepalive && f.client_count == 0, "authenticated UDP did not arm a passive reply");
    peer->passive_keepalive_millis = wireguardRecoveryNow() - KEEPALIVE_TIMEOUT * 1000U;

    discard tosSetCurrentWorker(1);
    line_t *carrier = f.ingress[1];
    tunnelHoldPressure(f.adapter, carrier, false);
    discard tosSetCurrentWorker(0);
    wireguardserverTick(f.state->timer);
    twfRequire(peer->passive_keepalive && atomicLoad(&f.state->dispatch.count) == 0,
               "paused carrier consumed the due reply");
    discard tosSetCurrentWorker(1);
    tunnelReleaseDownstreamInput(f.adapter, carrier);
    discard tosSetCurrentWorker(0);

    const uint64_t before = peer->curr_keypair.sending_counter;
    atomicStore(&f.state->dispatch.count, kWireGuardDispatchMaxMessages);
    wireguardserverTick(f.state->timer);
    twfRequire(peer->passive_keepalive && atomicLoad(&f.state->dispatch.count) == kWireGuardDispatchMaxMessages &&
                   peer->curr_keypair.sending_counter == before,
               "full WireGuard dispatch consumed the due reply");
    atomicStore(&f.state->dispatch.count, 0);
    workerMessagesCloseAdmission(&f.env.workers[1]);
    wireguardserverTick(f.state->timer);
    twfRequire(peer->passive_keepalive && atomicLoad(&f.state->dispatch.count) == 0,
               "worker refusal consumed the due reply");
    twfRequire(workerMessagesOpenAdmission(&f.env.workers[1]), "failed to reopen carrier worker admission");
    wireguardserverTick(f.state->timer);
    twfRequire(! peer->passive_keepalive && atomicLoad(&f.state->dispatch.count) == 1,
               "writable carrier failed to admit the pending reply");
    discard tosSetCurrentWorker(1);
    tunnelHoldPressure(f.adapter, carrier, false);
    tosPumpWorker(&f.env, 1);
    twfRequire(f.client_count == 1 &&
                   sbufGetLength(f.to_client[0]) == sizeof(message_transport_data_t) + WIREGUARD_AUTHTAG_LEN &&
                   wireguardGetMessageType(sbufGetRawPtr(f.to_client[0]), sbufGetLength(f.to_client[0])) ==
                       MESSAGE_TRANSPORT_DATA,
               "a later Pause swallowed the already-admitted keepalive");

    discard tosSetCurrentWorker(0);
    peer->curr_keypair.keypair_millis = getTickMS() - REJECT_AFTER_TIME * 1000U;
    sbuf_t *pending                   = replyToClient(&f);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, tunnelchainGetWorkerPacketLine(f.chain, 0), pending);
    tosPumpWorker(&f.env, 0);
    twfRequire(f.state->binding_head->pending == pending, "keyless return packet did not occupy the binding slot");
    discard tosSetCurrentWorker(1);
    tunnelCloseFrom(f.adapter, carrier);
    twfRequire(f.state->binding_head->pending == NULL &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, pending) &&
                   ! twfLedgerContains(g_twf_buffers.recycled, g_twf_buffers.recycled_count, pending),
               "carrier worker retained or locally recycled another worker's pending buffer");
    discard tosSetCurrentWorker(0);
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void caseQueuedShutdown(wid_t workers, bool foreign, bool owner_first)
{
    testCaseSet("WireGuardServer queued ingress/output shutdown");
    wg_server_fixture_t f;
    wgServerFixtureSetupInOrder(&f, workers, "", owner_first);
    twfRequire((f.adapter->chain_index < f.server->chain_index) == owner_first, "unexpected worker drain order");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "normal startup failed");
    wgServerFixturePump(&f);
    wgServerFixtureProof(&f);
    wgServerFixtureOpenUdp(&f);
    const wid_t    ingress_worker = workers - 1;
    const unsigned outputs        = f.client_count;
    discard        tosSetCurrentWorker(ingress_worker);
    sbuf_t        *junk = bufferpoolGetSmallBuffer(f.env.pools[ingress_worker]);
    sbufSetLength(junk, 4);
    sbufWriteZeros(junk, 4);
    tunnelNextUpstreamPayload(f.adapter, f.ingress[ingress_worker], junk);
    discard    tosSetCurrentWorker(0);
    binding_t *binding = f.state->binding_head;
    sbuf_t    *packet  = bufferpoolGetSmallBuffer(f.env.pools[0]);
    sbufSetLength(packet, 4);
    sbufWriteZeros(packet, 4);
    twfRequire(wireguardserverOutput(
                   f.state, packet, f.state->engine.first_peer, &binding->ingress->ip, binding->ingress->port),
               "authenticated output did not queue");
    twfRequire(atomic_load(&f.state->dispatch.count) == 2 && atomic_load(&binding->ingress->references) == 4,
               "queued work did not retain exact ingress ownership");
    nodemanagerQuiesceRequest();
    if (foreign)
    {
        /* Detachment is an actual worker API. Its pending cleanup is explicitly
         * legal after the owner's loop has ceased normal dispatch. */
        for (wid_t wid = 0; wid < workers; ++wid)
        {
            discard                 tosSetCurrentWorker(wid);
            wloop_t                *loop;
            worker_message_queue_t *queue;
            workerMessagesCloseAdmissionAndDetach(&f.env.workers[wid], &loop, &queue);
            pthread_t thread;
            twfRequire(pthread_create(&thread, NULL, cancelDetached, queue) == 0 && pthread_join(thread, NULL) == 0,
                       "foreign detached cleanup failed");
            workerMessagesDestroyDetached(queue);
            /* Preserve the saved loop for the owner's remaining lifecycle. */
            f.env.workers[wid].loop = loop;
        }
    }
    else
        wgServerFixturePump(&f); /* Accepted dispatch executes its closed-gate path. */
    twfRequire(atomic_load(&f.state->dispatch.count) == 0 && atomic_load(&f.state->dispatch.bytes) == 0 &&
                   atomic_load(&binding->ingress->references) == 2 && f.client_count == outputs &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, junk) &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, packet),
               "closed admission published, rearmed, or failed to settle queued work exactly once");
    discard tosSetCurrentWorker(0);
    packet = bufferpoolGetSmallBuffer(f.env.pools[0]);
    sbufSetLength(packet, 4);
    twfRequire(! wireguardserverOutput(
                   f.state, packet, f.state->engine.first_peer, &binding->ingress->ip, binding->ingress->port) &&
                   atomicLoad(&f.state->dispatch.count) == 0 &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, packet),
               "post-close output retained its packet or reacquired dispatch admission");
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
    twfRequire(f.ingress_finished == 1, "ingress was not destroyed exactly once by its creator");
}

static void caseRetirementShutdown(wid_t workers, bool completion_pending)
{
    testCaseSet("WireGuardServer shutdown while retirement or completion is pending");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, workers, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "startup failed");
    wgServerFixturePump(&f);
    wgServerFixtureProof(&f);
    wgServerFixtureOpenUdp(&f);
    binding_t     *binding = f.state->binding_head;
    const uint64_t epoch   = binding->epoch;
    if (completion_pending)
    {
        held_retirement = (held_retirement_t) {.worker_count = workers};
        wg_submit_hook  = holdRetirementCompletion;
    }
    wireguardserverRetireBinding(f.state, binding);
    twfRequire(wireguardserverBindingByEpoch(f.state, epoch) == binding && binding->retiring && ! binding->usable,
               "retirement did not close the existing binding before posting owner work");
    if (completion_pending)
    {
        wgServerFixturePump(&f);
        wgServerFixturePump(&f);
        twfRequire(held_retirement.callback != NULL && wireguardserverBindingByEpoch(f.state, epoch) == binding,
                   "completion was not held behind the owner acknowledgments");
        wg_submit_hook = NULL;
    }
    wgServerFixtureQuiesce(&f);
    if (completion_pending)
    {
        pthread_t thread;
        twfRequire(pthread_create(&thread, NULL, cancelHeldRetirement, NULL) == 0 && pthread_join(thread, NULL) == 0,
                   "foreign retirement completion cleanup failed");
    }
    twfRequire(wireguardserverBindingByEpoch(f.state, epoch) == binding && binding->retiring && ! binding->usable &&
                   binding->epoch == epoch,
               "canceled retirement reopened a range or lost its binding context");
    wireguardserverReconcile(f.state, false);
    twfRequire(wireguardserverBindingByEpoch(f.state, epoch) == binding && binding->retiring && binding->epoch == epoch,
               "failed retirement completion permitted range reuse");
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static unsigned int published;

typedef enum output_settlement
{
    kPublishAll,
    kRetireBeforePublish,
    kStopBeforePublish,
    kCloseBeforePublish,
    kCloseOnPublish
} output_settlement_t;

static void queueFeedback(tunnel_t *receiver, line_t *line)
{
    const bool packet = tunnelchainIsWorkerPacketLine(receiver->chain, line);
    // Repeated Est deliveries wait for the current receiver to return.
    if (! packet)
        receiver->fnEstD = wgAdapterEst;
    for (unsigned i = 0; i < 65; ++i)
        tunnelPrevDownstreamEst(packet ? receiver : receiver->next, line);
}

static input_result_t recordHandoff(tunnel_t *receiver, line_t *line, input_t *input)
{
    sbuf_t    *packet = inputTake(input);
    const bool inner = tunnelchainIsWorkerPacketLine(receiver->chain, line);
    if (! inner)
        twfRequire(line->routing_context.peer_source_port == 42000, "reply lost the ingress peer");
    ++published;
    const uint8_t *bytes = sbufGetRawPtr(packet);
    twfRequire(sbufGetLength(packet) == 29 && GET_BE16(bytes + 20) == 40000 + published && bytes[28] == published,
               "busy delivery reordered packets or lost their endpoints");
    lineReuseBuffer(line, packet);
    return kInputReady;
}

static input_result_t closeOnHandoff(tunnel_t *receiver, line_t *line, input_t *input)
{
    discard recordHandoff(receiver, line, input);
    tunnelCloseFrom(receiver, line);
    server_line_t *slot = lineGetState(line, receiver->next);
    twfRequire(slot->ingress != NULL && line->routing_context.peer_source_port == 42000,
               "receiver close detached ingress before handoff returned");
    return kInputReady;
}

static void caseBusyOutput(bool inner, output_settlement_t settlement, bool blocked)
{
    enum
    {
        kBurst = 129 // More than two output turns.
    };
    testCaseSet("WireGuardServer rechecks held publication after dispatcher feedback");
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 1, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "startup failed");
    wgServerFixturePump(&f);
    wgServerFixtureProof(&f);
    binding_t *binding = f.state->binding_head;
    line_t    *line    = inner ? tunnelchainGetWorkerPacketLine(f.chain, 0) : f.ingress[0];
    published          = 0;
    if (inner)
    {
        f.state->ptc_node.instance->fnInitU    = queueFeedback;
        f.state->ptc_node.instance->fnPayloadU = recordHandoff;
        tunnelNextUpstreamInit(f.server, line);
    }
    else
    {
        f.adapter->fnEstD     = queueFeedback;
        f.adapter->fnPayloadD = settlement == kCloseOnPublish ? closeOnHandoff : recordHandoff;
        tunnelPrevDownstreamEst(f.server, line);
    }
    twfRequire(lineRunnableEventCount(line) != 0, "test requires a pending feedback turn");
    held_retirement_t jobs[kBurst];
    size_t charge = 0;
    for (unsigned i = 1; i <= kBurst; ++i)
    {
        sbuf_t *packet                = wgServerFixtureUdpPacket(&f, (uint16_t) (40000 + i));
        sbufGetMutablePtr(packet)[28] = (uint8_t) i;
        twfRequire(calcFullPacketChecksum(sbufGetMutablePtr(packet), sbufGetLength(packet)),
                   "failed to update packet checksum");
        charge += sbufGetAllocationCharge(packet) + sizeof(wireguardserver_delivery_t);
        if (inner)
            wireguardserverInner(f.state, packet, binding->peer);
        else
        {
            // Execute the posted job without letting the dispatcher wake run first.
            held_retirement = (held_retirement_t) {0};
            wg_submit_hook  = holdPostedJob;
            twfRequire(
                wireguardserverOutput(f.state, packet, binding->peer, &binding->ingress->ip, binding->ingress->port),
                "busy carrier output was refused");
            wg_submit_hook = NULL;
            twfRequire(held_retirement.callback != NULL, "missing held output");
            jobs[i - 1] = held_retirement;
        }
    }

    // The engine cannot admit new work through a hold. Let the whole
    // burst reach the worker inbox before stopping this receiver.
    for (unsigned i = 0; ! inner && i < kBurst; ++i)
    {
        if (blocked && i == 2)
        {
            // Install the receiver wait before growing the pending FIFO.
            tunnelHoldDownstreamInput(f.adapter, line);
            for (unsigned turn = 0; turn < 3; ++turn)
                wgServerFixturePump(&f);
            twfRequire(published == 0 && atomicLoad(&f.state->dispatch.count) == kBurst &&
                           wireguardserver_fifo_t_size(&binding->ingress->output.pending) == 2 &&
                           tunnelNotifyPending(f.server, line, false, kNotifyGateOpen) &&
                           ! tunnelWakePending(&binding->ingress->output.ingress_wake),
                       "blocked carrier output lost its binding check or polled the receiver");
        }
        const held_retirement_t *job = &jobs[i];
        job->callback(&f.env.workers[0], job->arg1, job->arg2, job->arg3);
    }
    twfRequire(published == 0 && atomicLoad(&f.state->dispatch.count) == kBurst &&
                   (size_t) atomicLoad(&f.state->dispatch.bytes) == charge,
               "unsettled authenticated output lost its validation boundary or queue charge");
    if (settlement == kRetireBeforePublish)
        wireguardserverRetireBinding(f.state, binding);
    if (blocked && settlement != kStopBeforePublish && settlement != kCloseBeforePublish)
        tunnelReleaseDownstreamInput(f.adapter, line);
    if (settlement == kStopBeforePublish)
    {
        wgServerFixtureQuiesce(&f);
        twfRequire(! atomicLoad(&f.state->dispatch.count) && ! atomicLoad(&f.state->dispatch.bytes),
                   "worker quiescence retained queued output reservations");
        if (blocked)
            twfRequire(! tunnelNotifyPending(f.server, line, false, kNotifyGateOpen),
                       "worker quiescence retained the blocked ingress notification");
        wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
        twfRequire(published == 0, "shutdown published queued output");
        return;
    }
    if (settlement == kCloseBeforePublish)
    {
        lineRef(line);
        tunnelCloseFrom(f.adapter, line);
    }
    for (unsigned i = 0; i < 5; ++i)
        wgServerFixturePump(&f);
    twfRequire(atomicLoad(&f.state->dispatch.count) == 0 && atomicLoad(&f.state->dispatch.bytes) == 0,
               "output retained its dispatch reservation");
    if (settlement == kCloseOnPublish)
        twfRequire(published == 1 && f.ingress[0] == NULL && f.ingress_finished == 1,
                   "first handoff did not cancel its sibling and release the exact ingress");
    else
        twfRequire(published == (settlement == kPublishAll ? kBurst : 0),
                   "stale output escaped or live packets were lost");
    if (! inner && settlement == kPublishAll)
        twfRequire(wireguardserver_fifo_t_capacity(&binding->ingress->output.pending) == 0,
                   "empty ingress retained the burst's packet storage");
    if (settlement == kCloseBeforePublish)
    {
        twfRequire(! lineIsAlive(line) && f.ingress_finished == 1, "late output survived adapter close");
        lineUnref(line);
    }
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

int main(void)
{
    for (output_settlement_t settlement = kPublishAll; settlement <= kCloseOnPublish; ++settlement)
    {
        caseBusyOutput(false, settlement, false);
        caseBusyOutput(false, settlement, true);
        if (settlement != kCloseBeforePublish && settlement != kCloseOnPublish)
            caseBusyOutput(true, settlement, false);
    }
    caseMissingAuthority();
    caseConnectionSettings(1500, "", 1420, TCP_CC_BBR3);
    caseConnectionSettings(1280, "", 1280, TCP_CC_BBR3);
    caseConnectionSettings(1280, ",\"mtu\":1440", 1440, TCP_CC_BBR3);
    caseConnectionSettings(1500, ",\"tcp-congestion-control\":\"classic\"", 1420, TCP_CC_CLASSIC);
    caseConnectionSettings(1500, ",\"tcp-congestion-control\":\"bbr3\"", 1420, TCP_CC_BBR3);
    casePartialConstruction(1, ",\"tcp-congestion-control\":\"unknown\"");
    caseLastDispatchSlot();
    caseLocalCarrierAdmission();
    caseCarrierAdmissionAndDetach();
    for (wid_t workers = 1; workers <= 4; workers += 3)
    {
        casePartialConstruction(workers, ",\"max-pending-bytes\":0");
        casePartialConstruction(workers, ",\"sweep-interval-ms\":0");
        caseStartupRefusal(workers, false);
        caseStartupRefusal(workers, true);
        casePacketInitPerWorker(workers);
        caseQueuedShutdown(workers, false, false);
        caseQueuedShutdown(workers, false, true);
        caseQueuedShutdown(workers, true, false);
        caseQueuedShutdown(workers, true, true);
        caseRetirementShutdown(workers, false);
        caseRetirementShutdown(workers, true);
    }
    return 0;
}
