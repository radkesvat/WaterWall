/* Real proof -> account refresh -> owner acknowledgments -> replacement proof.
 * Explicit message holds overlap old ingress, reverse output and inner affinity
 * with the range barrier; all production callbacks and cleanup paths run. */
#include "devices/device_flow_affinity.h"
#include "tunnel_flow_advanced.h"
#include "wireguard_server_fixture.h"
#include "wloop_internal.h"

typedef struct held_s
{
    wid_t                        wid;
    WorkerMessageCallback        run;
    WorkerMessageCleanupCallback cancel;
    void                        *args[3];
} held_t;
static held_t   held[16];
static unsigned held_count, retirement_message;
static bool     hold_jobs, submitting_retirement;
static line_t  *published_retiring_flow;
static unsigned flow_cleanups;

void __real_ptcRetireSourceRange(tunnel_t *, const ip_addr_t *, const ip_addr_t *, wid_t, ptc_retire_complete_fn,
                                 void *);
void __wrap_ptcRetireSourceRange(tunnel_t *, const ip_addr_t *, const ip_addr_t *, wid_t, ptc_retire_complete_fn,
                                 void *);
void __wrap_ptcRetireSourceRange(tunnel_t *t, const ip_addr_t *network, const ip_addr_t *mask, wid_t coordinator,
                                 ptc_retire_complete_fn callback, void *context)
{
    submitting_retirement = true;
    __real_ptcRetireSourceRange(t, network, mask, coordinator, callback, context);
    submitting_retirement = false;
}
static bool holdMessage(wid_t wid, WorkerMessageCallback run, WorkerMessageCleanupCallback cancel, void *a, void *b,
                        void *c)
{
    if (! hold_jobs && ! (submitting_retirement && wid == wg_fixture->env.count - 1))
        return false;
    twfRequire(held_count < 16, "held message inventory overflow");
    if (submitting_retirement)
        retirement_message = held_count;
    held[held_count++] = (held_t) {.wid = wid, .run = run, .cancel = cancel, .args = {a, b, c}};
    return true;
}

// Line tasks use the timed API even for zero delay. Its internal call to the
// force-queue function is in the same object file, so the linker cannot wrap it.
worker_message_submit_result_e __real_sendWorkerMessageTimedWithCleanup(wid_t, WorkerMessageCallback,
                                                                        WorkerMessageCleanupCallback, uint32_t, void *,
                                                                        void *, void *);
worker_message_submit_result_e __wrap_sendWorkerMessageTimedWithCleanup(wid_t, WorkerMessageCallback,
                                                                        WorkerMessageCleanupCallback, uint32_t, void *,
                                                                        void *, void *);
worker_message_submit_result_e __wrap_sendWorkerMessageTimedWithCleanup(wid_t wid, WorkerMessageCallback run,
                                                                        WorkerMessageCleanupCallback cancel,
                                                                        uint32_t delay_ms, void *a, void *b, void *c)
{
    if (delay_ms == 0 && wg_submit_hook && wg_submit_hook(wid, run, cancel, a, b, c))
        return kWorkerMessageSubmitAccepted;
    return __real_sendWorkerMessageTimedWithCleanup(wid, run, cancel, delay_ms, a, b, c);
}

static void runMessage(void *userdata)
{
    held_t *job = userdata;
    job->run(&wg_fixture->env.workers[job->wid], job->args[0], job->args[1], job->args[2]);
}
static void releaseMessage(unsigned i)
{
    held_t job = held[i];
    twfRequire(job.run != NULL, "message settled twice");
    held[i].run          = NULL;
    const wid_t previous = tosSetCurrentWorker(job.wid);
    wloopInvokeNormalCallback(wg_fixture->env.loops[job.wid], runMessage, &job);
    discard tosSetCurrentWorker(previous);
}
static void insertAccount(users_t *users, uint64_t id, const char *password, const char *range, const char *name,
                          uint64_t generation)
{
    user_t user;
    twfRequire(userCreate(&user, password), "replacement account create failed");
    userSetId(&user, id);
    user.limit.ips      = 1;
    user.limit.cons_out = 8;
    twfRequire(userSetWireGuardAllowedIps(&user, range) && usersAddUser(users, &user),
               "replacement account insert failed");
    userDestroy(&user);
    user_t *stored = usersLookupByIdentifier(users, id);
    twfRequire(usersSetUserName(users, stored, name), "replacement account name failed");
    stored->runtime.identity_generation_floor  = generation;
    stored->runtime.wireguard_generation_floor = generation;
}
static void refresh(wg_server_fixture_t *f, unsigned change)
{
    users_t next;
    twfRequire(usersCreate(&next), "refresh create failed");
    const uint64_t generation = authenticationclientUsersGeneration(f->auth) + 1;
    insertAccount(&next,
                  42,
                  change ? "rotated-secret" : "wireguard-lifecycle-account",
                  change == 2 ? "10.51.0.4/30" : "10.50.0.4/30",
                  "account-a",
                  generation);
    insertAccount(&next, 44, "unaffected-secret", "10.60.0.2/32", "unaffected", generation);
    if (change == 2)
        insertAccount(&next, 43, "wireguard-lifecycle-account", "10.50.0.4/30", "replacement", generation);
    mutexLock(&f->as->control_mutex);
    rwlockWriteLock(&f->as->users_lock);
    twfRequire(usersMigrateRuntimeStateByIdentifier(&next, &f->users), "refresh migration failed");
    usersPublishCandidate(&f->users, &next);
    atomicStoreU64(&f->as->users_generation, generation);
    rwlockWriteUnlock(&f->as->users_lock);
    mutexUnlock(&f->as->control_mutex);
    usersDestroy(&next);
}
static sbuf_t *packetFromBuffer(sbuf_t *buf, uint8_t protocol, bool unaffected, bool reverse, wid_t owner)
{
    const unsigned length = protocol == 6 ? 40 : 29;
    sbufSetLength(buf, length);
    sbufWriteZeros(buf, length);
    uint8_t *p = sbufGetMutablePtr(buf);
    p[0]       = 0x45;
    PUT_BE16(p + 2, length);
    p[8] = 64;
    p[9] = protocol;
    ip_addr_t source, destination;
    twfRequire(ipaddr_aton(unaffected ? "10.60.0.2" : "10.50.0.5", &source) && ipaddr_aton("203.0.113.2", &destination),
               "inner address failed");
    memoryCopy(p + (reverse ? 16 : 12), &ip_2_ip4(&source)->addr, 4);
    memoryCopy(p + (reverse ? 12 : 16), &ip_2_ip4(&destination)->addr, 4);
    PUT_BE16(p + 22, 8080);
    if (protocol == 6)
    {
        PUT_BE32(p + 24, 1000);
        p[32] = 0x50;
        p[33] = TCP_SYN;
        PUT_BE16(p + 34, 16384);
    }
    else
    {
        PUT_BE16(p + 24, 9);
        p[28] = 42;
    }
    for (unsigned port = 40000; port < 65535; ++port)
    {
        PUT_BE16(p + 20, port);
        wid_t selected;
        twfRequire(deviceFlowAffineWID(p, length, &selected), "flow owner selection failed");
        if (selected == owner)
        {
            twfRequire(calcFullPacketChecksum(p, length), "inner checksum failed");
            return buf;
        }
    }
    twfRequire(false, "flow owner not found");
    return NULL;
}
static sbuf_t *packet(wg_server_fixture_t *f, uint8_t protocol, bool unaffected, bool reverse, wid_t owner)
{
    return packetFromBuffer(bufferpoolGetSmallBuffer(f->env.pools[0]), protocol, unaffected, reverse, owner);
}
static unsigned owned(wg_server_fixture_t *f, wid_t wid, const char *address)
{
    ptc_tstate_t *ptc = tunnelGetState(f->state->ptc_node.instance);
    ip_addr_t     ip;
    twfRequire(ipaddr_aton(address, &ip), "owned filter invalid");
    unsigned count = 0;
    for (line_t *line = ptc->owned_lines[wid]; line;
         line         = ((ptc_lstate_t *) lineGetState(line, f->state->ptc_node.instance))->owned_next)
        if (ipAddrCmp(&lineGetSourceAddressContext(line)->ip_address, &ip))
            ++count;
    return count;
}
static void observeRetiredFlow(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    discard t;
    twfRequire(line == published_retiring_flow && lineIsOnCurrentWorker(line) && lineIsAlive(line),
               "retirement notified the wrong line or worker");
    twfRequire(reason == kLineCleanupAbort && ! flow_cleanups++, "revocation did not force cleanup exactly once");
}
static void requireProtocolsEmpty(wg_server_fixture_t *f)
{
    ptc_tstate_t *ptc = tunnelGetState(f->state->ptc_node.instance);
    for (wid_t wid = 0; wid < f->env.count; ++wid)
    {
        twfRequire(lineIsAlive(tunnelchainGetWorkerPacketLine(f->chain, wid)),
                   "retirement closed a shared worker packet line");
        twfRequire(owned(f, wid, "10.50.0.5") == 0, "affected normal line survived retirement");
        interface_route_context_t *route = ptc->routes_v4[wid];
        if (! route)
            continue;
        const wid_t       previous = tosSetCurrentWorker(wid);
        ww_lwip_engine_t *previous_engine;
        twfRequire(wwLwipEngineEnter(route->engine, &previous_engine), "protocol inspection enter failed");
        ip_addr_t affected;
        twfRequire(ipaddr_aton("10.50.0.5", &affected), "affected address failed");
        for (struct udp_pcb *pcb = udp_pcbs; pcb; pcb = pcb->next)
            twfRequire(pcb == route->udp_pcb || ! ipAddrCmp(&pcb->remote_ip, &affected),
                       "affected preline UDP survived");
        for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next)
            twfRequire(! ipAddrCmp(&pcb->remote_ip, &affected), "affected preline TCP survived");
        wwLwipEngineLeave(route->engine, previous_engine);
        discard tosSetCurrentWorker(previous);
    }
    twfRequire(ptc->drain_count == 0, "affected drain survived retirement");
}
static uint8_t expected_datagram[29];

static void receiveRecoveredPacket(void *context, sbuf_t *buf, wireguard_peer_t *peer)
{
    twfRequire(sbufGetLength(buf) == sizeof(expected_datagram) &&
                   memcmp(sbufGetRawPtr(buf), expected_datagram, sizeof(expected_datagram)) == 0,
               "recovery did not deliver the original first datagram");
    wgClientInner(context, buf, peer);
}

typedef enum recovery_pressure_case_e
{
    kRecoveryNormal = 0,
    kRecoveryFreshDuringPause,
    kRecoveryFullCount,
    kRecoveryFullBytes,
    kRecoveryShortOneByte,
    kRecoveryExactBytes,
    kRecoveryLastCount,
    kRecoveryExpireWhileBlocked,
    kRecoveryFreshSmallerThanHeld,
} recovery_pressure_case_t;

static void checkBlockedTick(wg_server_fixture_t *f, const sbuf_t *first, uint32_t original_since, size_t first_charge,
                             uint64_t send_counter, unsigned expected_count, size_t expected_bytes)
{
    const binding_t        *binding = f->state->binding_head;
    const wireguard_peer_t *peer    = f->state->engine.first_peer;
    wireguardserverTick(f->state->timer);
    twfRequire(binding->pending == first && binding->pending_since == original_since &&
                   f->state->pending_rekey_bytes == first_charge && f->state->has_pending &&
                   atomicLoad(&f->state->dispatch.count) == expected_count &&
                   (size_t) atomicLoad(&f->state->dispatch.bytes) == expected_bytes &&
                   peer->curr_keypair.sending_counter == send_counter && f->client_count == 0 && f->delivered == 0,
               "blocked tick altered or discarded the held rekey reply");
}

static void checkRecoveredOnce(wg_server_fixture_t *f)
{
    twfRequire(f->delivered == 1 && f->state->binding_head->pending == NULL && f->state->pending_rekey_bytes == 0 &&
                   atomicLoad(&f->state->dispatch.count) == 0 && (size_t) atomicLoad(&f->state->dispatch.bytes) == 0,
               "server failed to deliver the held reply once with balanced accounting");
    wireguardserverTick(f->state->timer);
    wgServerFixtureExchange(f);
    twfRequire(f->delivered == 1 && f->state->binding_head->pending == NULL && f->state->pending_rekey_bytes == 0 &&
                   atomicLoad(&f->state->dispatch.count) == 0 && (size_t) atomicLoad(&f->state->dispatch.bytes) == 0,
               "subsequent tick duplicated the delivered reply or leaked accounting");
}

static void caseServerInitiatedRecoveryVariant(recovery_pressure_case_t kind)
{
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 2, "");
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    discard           tosSetCurrentWorker(0);
    wireguard_peer_t *peer = f.state->engine.first_peer;
    /* Expire the key between timer ticks. The UDP carrier and authorization stay live. */
    peer->curr_keypair.keypair_millis = getTickMS() - REJECT_AFTER_TIME * 1000U;
    f.client.callbacks.inner          = receiveRecoveredPacket;
    sbuf_t      *first_buf            = kind == kRecoveryFreshSmallerThanHeld ? bufferpoolGetLargeBuffer(f.env.pools[0])
                                                                              : bufferpoolGetSmallBuffer(f.env.pools[0]);
    sbuf_t      *first                = packetFromBuffer(first_buf, 17, false, true, 0);
    const size_t first_charge         = sbufGetAllocationCharge(first);
    memcpy(expected_datagram, sbufGetRawPtr(first), sizeof(expected_datagram));
    line_t      *line         = tunnelchainGetWorkerPacketLine(f.chain, 0);
    const size_t before_bytes = (size_t) atomicLoad(&f.state->dispatch.bytes);
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, line, first);
    const size_t after_bytes = (size_t) atomicLoad(&f.state->dispatch.bytes);
    twfRequire(after_bytes > before_bytes, "initial submission did not charge dispatch bytes");
    const size_t job_charge = after_bytes - before_bytes;
    sbuf_t      *second     = packet(&f, 17, false, true, 0);
    sbufGetMutablePtr(second)[28] ^= 1;
    twfRequire(calcFullPacketChecksum(sbufGetMutablePtr(second), sbufGetLength(second)), "checksum failed");
    tunnelPrevDownstreamPayload(f.state->ptc_node.instance, line, second);
    wgServerFixturePump(&f);
    wireguardserverTick(f.state->timer);
    wgServerFixturePump(&f);
    twfRequire(f.client_count == 1 &&
                   wireguardGetMessageType(sbufGetRawPtr(f.to_client[0]), sbufGetLength(f.to_client[0])) ==
                       MESSAGE_HANDSHAKE_INITIATION,
               "server demand did not initiate exactly one handshake on the live carrier");
    if (kind == kRecoveryNormal)
        wgServerFixtureExchange(&f);
    else
    {
        /* A new key may become usable during Pause. The next fresh datagram or
         * timer tick after Resume must respect the occupied slot and dispatch capacity. */
        discard tosSetCurrentWorker(1);
        tunnelHoldPressure(f.adapter, f.ingress[1], false);
        discard tosSetCurrentWorker(0);
        wgServerFixtureExchange(&f);
        twfRequire(wireguardCommonPeerCanSend(peer) && f.state->binding_head->pending == first &&
                       f.state->pending_rekey_bytes == first_charge && f.delivered == 0,
                   "response during Pause failed to install a key and retain the original packet");
        discard tosSetCurrentWorker(1);
        tunnelReleaseDownstreamInput(f.adapter, f.ingress[1]);
        discard tosSetCurrentWorker(0);
        twfRequire(f.state->binding_head->pending == first && f.state->pending_rekey_bytes == first_charge &&
                       f.state->has_pending && f.delivered == 0 && f.client_count == 0 &&
                       atomicLoad(&f.state->dispatch.count) == 0 && (size_t) atomicLoad(&f.state->dispatch.bytes) == 0,
                   "Resume altered pending state or dispatch counters before worker 0 serviced it");

        f.state->binding_head->pending_since -= 1000U;
        const uint32_t        original_since = f.state->binding_head->pending_since;
        const uint64_t        send_counter   = peer->curr_keypair.sending_counter;
        wireguard_dispatch_t *dispatch       = &f.state->dispatch;

        if (kind == kRecoveryFreshDuringPause)
        {
            sbuf_t *fresh = packet(&f, 17, false, true, 0);
            sbufGetMutablePtr(fresh)[28] ^= 2;
            twfRequire(calcFullPacketChecksum(sbufGetMutablePtr(fresh), sbufGetLength(fresh)), "checksum failed");
            tunnelPrevDownstreamPayload(f.state->ptc_node.instance, line, fresh);
            wgServerFixtureExchange(&f);
            twfRequire(f.delivered == 1 && f.state->binding_head->pending == NULL && f.state->pending_rekey_bytes == 0,
                       "fresh packet did not service and release the occupied rekey slot");
        }
        else if (kind == kRecoveryFullCount || kind == kRecoveryFullBytes || kind == kRecoveryShortOneByte)
        {
            const unsigned sim_count = kind == kRecoveryFullCount ? kWireGuardDispatchMaxMessages : 0;
            const size_t   sim_bytes =
                kind == kRecoveryFullBytes
                      ? kWireGuardDispatchMaxBytes
                      : (kind == kRecoveryShortOneByte ? kWireGuardDispatchMaxBytes - (job_charge - 1U) : 0);
            atomicStore(&dispatch->count, sim_count);
            atomicStore(&dispatch->bytes, sim_bytes);
            checkBlockedTick(&f, first, original_since, first_charge, send_counter, sim_count, sim_bytes);
            checkBlockedTick(&f, first, original_since, first_charge, send_counter, sim_count, sim_bytes);
            atomicSub(&dispatch->count, sim_count);
            atomicSub(&dispatch->bytes, sim_bytes);
            wireguardserverTick(f.state->timer);
            wgServerFixtureExchange(&f);
            checkRecoveredOnce(&f);
        }
        else if (kind == kRecoveryExactBytes)
        {
            const size_t sim_bytes = kWireGuardDispatchMaxBytes - job_charge;
            atomicStore(&dispatch->bytes, sim_bytes);
            wireguardserverTick(f.state->timer);
            twfRequire(f.state->binding_head->pending == NULL && f.state->pending_rekey_bytes == 0 &&
                           atomicLoad(&dispatch->count) == 1 &&
                           (size_t) atomicLoad(&dispatch->bytes) == kWireGuardDispatchMaxBytes && f.client_count == 0,
                       "exact byte budget did not queue the held reply immediately");
            atomicSub(&dispatch->bytes, sim_bytes);
            wgServerFixtureExchange(&f);
            checkRecoveredOnce(&f);
        }
        else if (kind == kRecoveryLastCount)
        {
            const unsigned sim_count = kWireGuardDispatchMaxMessages - 1U;
            atomicStore(&dispatch->count, sim_count);
            wireguardserverTick(f.state->timer);
            twfRequire(f.state->binding_head->pending == NULL && f.state->pending_rekey_bytes == 0 &&
                           atomicLoad(&dispatch->count) == kWireGuardDispatchMaxMessages &&
                           (size_t) atomicLoad(&dispatch->bytes) == job_charge && f.client_count == 0,
                       "last dispatch slot did not queue the held reply immediately");
            wgServerFixtureExchangePending(&f, sim_count);
            twfRequire(f.delivered == 1 && atomicLoad(&dispatch->count) == sim_count &&
                           (size_t) atomicLoad(&dispatch->bytes) == 0,
                       "pumping with simulated slots corrupted real queue reservations");
            atomicSub(&dispatch->count, sim_count);
            checkRecoveredOnce(&f);
        }
        else if (kind == kRecoveryExpireWhileBlocked)
        {
            const unsigned sim_count = kWireGuardDispatchMaxMessages;
            atomicStore(&dispatch->count, sim_count);
            checkBlockedTick(&f, first, original_since, first_charge, send_counter, sim_count, 0);
            f.state->binding_head->pending_since = getTickMS() - REKEY_ATTEMPT_TIME * 1000U;
            wireguardserverTick(f.state->timer);
            twfRequire(f.state->binding_head->pending == NULL && f.state->pending_rekey_bytes == 0 &&
                           ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, first) &&
                           atomicLoad(&dispatch->count) == sim_count && (size_t) atomicLoad(&dispatch->bytes) == 0 &&
                           peer->curr_keypair.sending_counter == send_counter && f.client_count == 0 &&
                           f.delivered == 0,
                       "expired held reply survived or bypassed a full dispatch queue");
            atomicSub(&dispatch->count, sim_count);
            wireguardserverTick(f.state->timer);
            wgServerFixtureExchange(&f);
            twfRequire(f.delivered == 0, "expired held reply was delivered after capacity returned");
        }
        else if (kind == kRecoveryFreshSmallerThanHeld)
        {
            sbuf_t      *fresh_b      = packet(&f, 17, false, true, 0);
            const size_t b_charge     = sbufGetAllocationCharge(fresh_b);
            const size_t job_overhead = job_charge - first_charge;
            const size_t b_job_charge = b_charge + job_overhead;
            twfRequire(b_charge < first_charge && b_job_charge < job_charge,
                       "expected fresh packet B to have a smaller allocation than held packet A");
            const size_t sim_bytes = kWireGuardDispatchMaxBytes - b_job_charge;
            atomicStore(&dispatch->bytes, sim_bytes);
            tunnelPrevDownstreamPayload(f.state->ptc_node.instance, line, fresh_b);
            twfRequire(atomicLoad(&dispatch->count) == 1 &&
                           (size_t) atomicLoad(&dispatch->bytes) == kWireGuardDispatchMaxBytes,
                       "smaller fresh packet B was not admitted into remaining dispatch space");
            tosPumpWorker(&f.env, 0);
            twfRequire(
                f.state->binding_head->pending == first && f.state->binding_head->pending_since == original_since &&
                    f.state->pending_rekey_bytes == first_charge && f.state->has_pending &&
                    ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, fresh_b) &&
                    atomicLoad(&dispatch->count) == 0 && (size_t) atomicLoad(&dispatch->bytes) == sim_bytes &&
                    peer->curr_keypair.sending_counter == send_counter && f.client_count == 0 && f.delivered == 0,
                "smaller fresh packet B bypassed A or lost A under dispatch byte pressure");
            atomicSub(&dispatch->bytes, sim_bytes);
            wireguardserverTick(f.state->timer);
            wgServerFixtureExchange(&f);
            checkRecoveredOnce(&f);
        }
    }
    if (kind == kRecoveryNormal || kind == kRecoveryFreshDuringPause)
    {
        wireguardserverTick(f.state->timer);
        wgServerFixtureExchange(&f);
        twfRequire(f.delivered == 1, "server failed to send the first datagram exactly once");

        peer->curr_keypair.keypair_millis = getTickMS() - REJECT_AFTER_TIME * 1000U;
        keypairDestroy(&peer->prev_keypair);
        sbuf_t *pending = packet(&f, 17, false, true, 0);
        tunnelPrevDownstreamPayload(f.state->ptc_node.instance, line, pending);
        wgServerFixturePump(&f);
        twfRequire(twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, pending),
                   "fresh demand did not retain its packet");
        refresh(&f, 1);
        wireguardserverReconcile(f.state, false);
        twfRequire(! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, pending),
                   "credential retirement retained queued plaintext");
        wgServerFixturePump(&f);
    }
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void caseServerInitiatedRecovery(bool pause_during_rekey)
{
    caseServerInitiatedRecoveryVariant(pause_during_rekey ? kRecoveryFreshDuringPause : kRecoveryNormal);
}

static void caseIdleAccountRetirement(bool exhaust_quota)
{
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 1, "");
    user_t *account = usersLookupByIdentifier(&f.users, 42);
    if (exhaust_quota)
    {
        user_limit_t limit  = account->limit;
        limit.traffic.total = 1;
        twfRequire(usersSetUserLimit(&f.users, account, &limit), "traffic limit setup failed");
    }
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    binding_t     *binding    = f.state->binding_head;
    const uint64_t generation = binding->authorization.generation;
    const uint64_t epoch      = binding->epoch;
    wireguardserverTick(f.state->timer);
    twfRequire(binding->usable, "timer retired an eligible idle account");

    if (exhaust_quota)
        twfRequire(usersAddTraffic(&f.users, account, 1, 0), "local usage charge failed");
    else
        userSetClientViewExpiry(account, authenticationclientLocalTimeMS(), true);
    twfRequire(authenticationclientUsersGeneration(f.auth) == generation, "local eligibility changed table generation");
    wireguardserverTick(f.state->timer);
    twfRequire(wireguardserverBindingByEpoch(f.state, epoch) == binding && binding->retiring && ! binding->usable,
               "timer did not retire the idle account while reserving its range for cleanup");
    wgServerFixturePump(&f);
    twfRequire(wireguardserverBindingByEpoch(f.state, epoch) == NULL, "worker cleanup kept the retired idle binding");
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void proveOther(wg_server_fixture_t *f, wireguard_device_t *other)
{
    *other                  = (wireguard_device_t) {0};
    char    private_key[45] = {0};
    user_t *account         = usersLookupByIdentifier(&f->users, 44);
    twfRequire(wwBase64Encode(account->sha256_pass.bytes, 32, private_key) == 44, "unaffected key failed");
    twfRequire(wireguardCommonInit(
                   other, private_key, f, (wireguard_callbacks_t) {.output = wgClientOutput, .inner = wgClientInner}),
               "unaffected client failed");
    cJSON *peer =
        cJSON_Parse("{\"publickey\":\"GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=\",\"allowedips\":\"0.0.0.0/0\"}");
    size_t index;
    twfRequire(wireguardCommonAddConfiguredPeer(other, peer, &index), "unaffected peer failed");
    cJSON_Delete(peer);
    twfRequire(wireguardifStartHandshake(other, other->first_peer, true) == ERR_OK, "unaffected initiation failed");
    wgServerFixtureExchangeClient(f, other, 0);
    twfRequire(f->state->binding_head->usable && f->state->binding_head->authorization.handle.user_id == 44,
               "unaffected proof failed");
    wireguardCommonSendInner(other, packet(f, 17, true, false, 0));
    wgServerFixtureExchangeClient(f, other, 0);
}
static void casePendingByteBudget(void)
{
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, 1, "");
    refresh(&f, 0);
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    binding_t         *first  = f.state->binding_head;
    wireguard_device_t client = {0};
    proveOther(&f, &client);
    binding_t *second = f.state->binding_head;
    twfRequire(first != second, "expected two authenticated peers");

    first->peer->curr_keypair.keypair_millis = second->peer->curr_keypair.keypair_millis =
        getTickMS() - REJECT_AFTER_TIME * 1000U;
    sbuf_t      *retained_packet     = packet(&f, 17, false, true, 0);
    const size_t charge              = sbufGetAllocationCharge(retained_packet);
    f.state->max_pending_rekey_bytes = charge;
    wireguardCommonSendInner(&f.state->engine, retained_packet);
    wireguardCommonSendInner(&f.state->engine, packet(&f, 17, true, true, 0));
    twfRequire(first->pending == retained_packet && second->pending == NULL && f.state->pending_rekey_bytes == charge,
               "two peers exceeded their shared pending byte budget");
    wireguardserverRetireBinding(f.state, first);
    twfRequire(f.state->pending_rekey_bytes == 0, "retirement retained the pending charge");
    retained_packet = packet(&f, 17, true, true, 0);
    wireguardCommonSendInner(&f.state->engine, retained_packet);
    twfRequire(second->pending == retained_packet && f.state->pending_rekey_bytes == charge,
               "remaining peer could not reuse pending capacity");
    wireguardDeviceDestroy(&client);
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}

static void scenario(wid_t workers)
{
    held_count = 0;
    wg_server_fixture_t f;
    wgServerFixtureSetup(&f, workers, "");
    refresh(&f, 0);
    twfRequire(wwStartupSucceeded(wgServerFixtureStart(&f)), "server startup failed");
    wgServerFixtureProof(&f);
    binding_t         *binding   = f.state->binding_head;
    const uint64_t     old_epoch = binding->epoch;
    wireguard_device_t unaffected;
    proveOther(&f, &unaffected);
    const uint64_t unaffected_epoch = f.state->binding_head->epoch;
    discard        tosSetCurrentWorker(0);
    wireguardCommonSendInner(&f.client, packet(&f, 17, false, false, workers - 1));
    wireguardCommonSendInner(&f.client, packet(&f, 6, false, false, workers - 1));
    wgServerFixtureExchange(&f);
    twfRequire(owned(&f, workers - 1, "10.50.0.5") > 0 && owned(&f, 0, "10.60.0.2") > 0, "real PTC admission missing");
    ptc_tstate_t *ptc = tunnelGetState(f.state->ptc_node.instance);
    for (line_t *line = ptc->owned_lines[workers - 1]; line != NULL;)
    {
        const ptc_lstate_t *ls = lineGetState(line, f.state->ptc_node.instance);
        if (ls->source_epoch == old_epoch && ls->next_init_sent)
        {
            twfRequire(published_retiring_flow == NULL, "expected one published flow from the retiring binding");
            published_retiring_flow = line;
        }
        line = ls->owned_next;
    }
    twfRequire(published_retiring_flow != NULL, "no published flow from the retiring binding");
    lineRef(published_retiring_flow);
    const unsigned finished = f.finished;
    flow_cleanups           = 0;
    f.sink->onLineCleanup   = observeRetiredFlow;
    refresh(&f, 0);
    wireguardserverReconcile(f.state, false);
    twfRequire(wireguardserverBindingByEpoch(f.state, old_epoch) == binding && binding->usable,
               "unchanged refresh replaced binding");

    wg_submit_hook = holdMessage;
    hold_jobs      = true;
    wireguardCommonSendInner(&f.client, packet(&f, 17, false, false, workers - 1));
    twfRequire(wireguardifStartHandshake(&f.client, f.client.first_peer, true) == ERR_OK, "held initiation failed");
    const wid_t ingress_wid = workers - 1;
    discard     tosSetCurrentWorker(ingress_wid);
    for (unsigned i = 0; i < f.server_count; ++i)
        tunnelNextUpstreamPayload(f.adapter, f.ingress[ingress_wid], f.to_server[i]);
    f.server_count = 0;
    discard tosSetCurrentWorker(0);
    tunnelDownstreamPayload(f.server, tunnelchainGetWorkerPacketLine(f.chain, 0), packet(&f, 17, false, true, 0));
    sbuf_t *old_send = bufferpoolGetSmallBuffer(f.env.pools[0]);
    sbufSetLength(old_send, 32);
    sbufWriteZeros(old_send, 32);
    twfRequire(wireguardserverOutput(f.state, old_send, binding->peer, &binding->ingress->ip, binding->ingress->port),
               "old output hold failed");
    const unsigned held_dispatches = atomic_load(&f.state->dispatch.count);
    /* A real UDP child exists before its queued Init and payload can run. */
    sbuf_t  *deferred = packet(&f, 17, false, false, workers - 1);
    uint8_t *bytes    = sbufGetMutablePtr(deferred);
    PUT_BE16(bytes + 22, 8081);
    for (unsigned port = 41000; port < 65535; ++port)
    {
        PUT_BE16(bytes + 20, port);
        wid_t selected;
        twfRequire(deviceFlowAffineWID(bytes, sbufGetLength(deferred), &selected), "deferred owner selection failed");
        if (selected == workers - 1)
            break;
    }
    twfRequire(calcFullPacketChecksum(bytes, sbufGetLength(deferred)), "deferred checksum failed");
    discard        tosSetCurrentWorker(workers - 1);
    const unsigned before_deferred = held_count;
    tunnelNextUpstreamPayload(f.server, tunnelchainGetWorkerPacketLine(f.chain, workers - 1), deferred);
    if (held_count == before_deferred + 1)
        releaseMessage(before_deferred); /* Cross-worker affinity first reaches the protocol owner. */
    twfRequire(held_count >= before_deferred + 2 && owned(&f, workers - 1, "10.50.0.5") >= 2,
               "deferred real PTC Init/payload was not held");
    discard tosSetCurrentWorker(0);
    hold_jobs                  = false;
    const unsigned stale_count = held_count;
    twfRequire(stale_count >= 4, "stale ingress/reverse/send work was not retained");
    sbuf_t *stale_affinity = packet(&f, 17, false, false, workers - 1);
    refresh(&f, 1);
    wireguardserverReconcile(f.state, false);
    twfRequire(binding->retiring && ! binding->usable && wireguardserverBindingByEpoch(f.state, old_epoch) == binding,
               "range barrier did not close");
    for (wid_t wid = 0; wid < workers; ++wid)
        tosPumpWorker(&f.env, wid);
    twfRequire(wireguardserverBindingByEpoch(f.state, old_epoch) == binding, "held owner acknowledgment was bypassed");
    twfRequire(f.finished == finished && ! flow_cleanups, "published flow closed before its retirement worker ran");
    f.state->receiving_generation = authenticationclientUsersGeneration(f.auth);
    user_t *rotated               = usersLookupByIdentifier(&f.users, 42);
    twfRequire(wireguardserverCandidate(f.state, rotated->wireguard_publickey) == NULL,
               "candidate overlapped retiring range");
    refresh(&f, 2); /* A further update must win over an outstanding lookup. */
    f.state->receiving_generation = authenticationclientUsersGeneration(f.auth);
    user_t *replacement           = usersLookupByIdentifier(&f.users, 43);
    twfRequire(wireguardserverCandidate(f.state, replacement->wireguard_publickey) == NULL,
               "replacement published before owner barrier");
    releaseMessage(retirement_message);
    twfRequire(f.finished == finished && flow_cleanups == 1 && ! lineIsAlive(published_retiring_flow),
               "retirement worker returned without aborting its published flow exactly once");
    wgServerFixturePump(&f);
    wgServerFixturePump(&f);
    twfRequire(wireguardserverBindingByEpoch(f.state, old_epoch) == NULL, "completed retirement kept the old epoch");
    requireProtocolsEmpty(&f);
    twfRequire(usersLookupByIdentifier(&f.users, 42)->runtime.active_cons_out == 0, "old identity leaked reservations");
    twfRequire(wireguardifStartHandshake(&f.client, f.client.first_peer, true) == ERR_OK,
               "replacement initiation failed");
    wgServerFixtureExchangePending(&f, held_dispatches);
    binding = f.state->binding_head;
    twfRequire(f.client.first_peer->curr_keypair.valid && binding->peer->curr_keypair.valid,
               "replacement proof failed to derive keys");
    twfRequire(binding->epoch != old_epoch && binding->authorization.handle.user_id == 43 &&
                   wireguardserverBindingCurrent(wireguardserverBindingByEpoch(f.state, unaffected_epoch)),
               "replacement proof adopted stale identity or disturbed unaffected peer");
    const unsigned opened = f.opened, output_count = f.client_count;
    for (unsigned i = 0; i < stale_count; ++i)
        if (held[i].run != NULL)
            releaseMessage(i);
    discard tosSetCurrentWorker(workers - 1);
    packetAffinityForwardTagged(((ptc_tstate_t *) tunnelGetState(f.state->ptc_node.instance))->input_affinity,
                                tunnelchainGetWorkerPacketLine(f.chain, workers - 1),
                                stale_affinity,
                                old_epoch);
    wgServerFixturePump(&f);
    twfRequire(f.opened == opened && f.finished == finished && flow_cleanups == 1 && f.client_count == output_count &&
                   binding->usable && binding->authorization.handle.user_id == 43,
               "stale queued work escaped the replacement epoch");
    requireProtocolsEmpty(&f);
    discard tosSetCurrentWorker(0);
    wireguardCommonSendInner(&f.client, packet(&f, 17, false, false, workers - 1));
    wgServerFixtureExchange(&f);
    twfRequire(f.opened == opened + 1 && usersLookupByIdentifier(&f.users, 43)->runtime.active_cons_out == 1,
               "fresh replacement traffic did not use current identity/reservation");
    twfRequire(usersLookupByIdentifier(&f.users, 44)->runtime.active_cons_out == 1, "unaffected reservation changed");
    f.sink->onLineCleanup = NULL;
    lineUnref(published_retiring_flow);
    published_retiring_flow = NULL;
    wg_submit_hook          = NULL;
    wireguardDeviceDestroy(&unaffected);
    wgServerFixtureClose(&f, wwLifecycleProcessShutdown());
}
int main(void)
{
    testCaseSet("wireguard_server_retirement_test");
    caseServerInitiatedRecovery(false);
    caseServerInitiatedRecovery(true);
    caseServerInitiatedRecoveryVariant(kRecoveryFullCount);
    caseServerInitiatedRecoveryVariant(kRecoveryFullBytes);
    caseServerInitiatedRecoveryVariant(kRecoveryShortOneByte);
    caseServerInitiatedRecoveryVariant(kRecoveryExactBytes);
    caseServerInitiatedRecoveryVariant(kRecoveryLastCount);
    caseServerInitiatedRecoveryVariant(kRecoveryExpireWhileBlocked);
    caseServerInitiatedRecoveryVariant(kRecoveryFreshSmallerThanHeld);
    caseIdleAccountRetirement(false);
    caseIdleAccountRetirement(true);
    casePendingByteBudget();
    scenario(1);
    scenario(4);
    return 0;
}
