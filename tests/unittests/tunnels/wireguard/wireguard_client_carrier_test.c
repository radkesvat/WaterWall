/* Client carrier ownership, endpoint validation, retry throttling, queued
 * replacement, and pending packets across key refusal and deadline expiry.
 * CTest: waterwall.wireguard_client_carrier_unit */
#include "WireGuardClient/structure.h"
#define __wrap_bufferpoolReuseBuffer carrierLedgerRecycle
#include "fixtures/failure/tunnel_orderly_shutdown_harness.h"
#undef __wrap_bufferpoolReuseBuffer
#include "fixtures/managed_lines.h"
#include "fixtures/user_runtime.h"
#include "fixtures/worker_shutdown.h"
#include "loggers/network_logger.h"
#include "net/tunnel_flow_advanced.h"

static unsigned carrier_inits, carrier_sends;
static bool     refuse_init, pause_init, replace_on_send, pause_on_send;
static bool     check_init_feedback;
static unsigned carrier_receives, pause_events;
static uint64_t received_carrier_id;
static uint32_t now_millis;
static unsigned clock_reads_until_advance;
static uint32_t advance_clock_to;

static buffer_pool_t *expected_recycle_pool;
static uintptr_t      expected_refused_packet;
static unsigned       expected_refused_recycles;

static wireguard_device_t remote_engine;
static ip_addr_t          carrier_source;
static sbuf_t            *remote_response;
static char               delivered_ids[16];
static size_t             delivered_count;
static char               nested_packet_id;
static unsigned           key_refusals;

void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *packet);
void __wrap_bufferpoolReuseBuffer(buffer_pool_t *pool, sbuf_t *packet)
{
    if (expected_recycle_pool != NULL)
    {
        twfRequire(currentThreadOwnsWorker(0) && pool == expected_recycle_pool,
                   "client queue drop used a pool outside the receiving worker");
        if ((uintptr_t) packet == expected_refused_packet)
        {
            ++expected_refused_recycles;
        }
    }
    carrierLedgerRecycle(pool, packet);
}

static void setTime(uint32_t millis)
{
    getCurrentWorkerLoop()->cur_hrtime = (uint64_t) millis * 1000U;
    now_millis                         = millis;
}

unsigned int __wrap_getTickMS(void);
unsigned int __wrap_getTickMS(void)
{
    if (clock_reads_until_advance != 0 && --clock_reads_until_advance == 0)
        setTime(advance_clock_to);
    return now_millis;
}

bool __wrap_isSystemUnderLoad(double threshold);
bool __wrap_isSystemUnderLoad(double threshold)
{
    discard threshold;
    return false;
}

void __real_wireguardCommonReceiveOnCarrier(wireguard_device_t *device, sbuf_t *packet, uint64_t carrier_id);
void __wrap_wireguardCommonReceiveOnCarrier(wireguard_device_t *device, sbuf_t *packet, uint64_t carrier_id);
void __wrap_wireguardCommonReceiveOnCarrier(wireguard_device_t *device, sbuf_t *packet, uint64_t carrier_id)
{
    if (remote_engine.first_peer != NULL)
    {
        __real_wireguardCommonReceiveOnCarrier(device, packet, carrier_id);
        return;
    }
    ++carrier_receives;
    received_carrier_id = carrier_id;
    reuseBuffer(packet);
}

static sbuf_t *makeInnerPacketIn(sbuf_t *packet, char id)
{
    const uint8_t bytes[] = {0x45, 0, 0, 21, 0, 0, 0, 0, 64, 253, 0, 0, 10, 1, 0, 1, 10, 1, 0, 2, (uint8_t) id};
    sbufWrite(packet, bytes, sizeof(bytes));
    sbufSetLength(packet, sizeof(bytes));
    return packet;
}

static sbuf_t *makeInnerPacket(buffer_pool_t *pool, char id)
{
    return makeInnerPacketIn(bufferpoolGetSmallBuffer(pool), id);
}

static size_t submitInnerPacket(tunnel_t *client, char id)
{
    sbuf_t      *packet = makeInnerPacket(getCurrentWorkerBufferPool(), id);
    const size_t charge = sbufGetAllocationCharge(packet);
    wireguardclientSendInner(client, packet, NULL);
    return charge;
}

static void observeInitFeedback(tunnel_t *client, line_t *line)
{
    if (check_init_feedback)
    {
        twfRequire(tunnelNotifyPending(client, line, true, kNotifyDelivery) &&
                       ! wireguardclientCarrierWritable(tunnelGetState(client)),
                   "feedback reached the client before it armed the carrier readiness wait");
        check_init_feedback = false;
    }
}

static void carrierInit(tunnel_t *t, line_t *line)
{
    ++carrier_inits;
    const address_context_t *destination = lineGetDestinationAddressContext(line);
    twfRequire(! addresscontextDestinationIsPinned(destination) && destination->port == 51820 &&
                   addresscontextClassifyTransport(destination) == kAddressContextTransportUdp &&
                   addresscontextIsIpType(destination),
               "carrier Init did not receive overridable initial UDP destination metadata");
    if (refuse_init)
        tunnelCloseFrom(t, line);
    else
    {
        /* A proxy can retain an unresolved logical hostname while selecting a
         * different physical transport. Client receive must not inspect it. */
        address_context_t *selected = lineGetDestinationAddressContext(line);
        addresscontextReset(selected);
        addresscontextDomainSet(selected, "relay.example.invalid", 21);
        addresscontextSetPort(selected, 443);
        addresscontextSetOnlyProtocol(selected, IP_PROTO_TCP);
        if (check_init_feedback)
            tunnelPrevDownstreamEst(t, line);
        if (pause_init)
        {
            pause_init                      = false;
            wireguardclient_tstate_t *state = tunnelGetState(t->prev);
            sbuf_t                   *early = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
            twfRequire(! state->engine.callbacks.output(state, early, NULL, NULL, 0) && carrier_sends == 0,
                       "WireGuard output reentered an unfinished carrier Init");
            for (unsigned i = 0; i < 65; ++i)
                tunnelPrevDownstreamEst(t, line);
            tunnelHoldPressure(t, line, true);
        }
    }
}
static input_result_t carrierPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *packet = inputTake(input);
    if (remote_engine.first_peer != NULL)
    {
        wireguardCommonReceive(&remote_engine, packet, &carrier_source, 51820);
        if (pause_on_send)
        {
            pause_on_send = false;
            for (unsigned i = 0; i < pause_events; ++i)
                tunnelPrevDownstreamEst(t, line);
            tunnelHoldPressure(t, line, true);
        }
        if (nested_packet_id != 0)
        {
            const char id    = nested_packet_id;
            nested_packet_id = 0;
            // Fresh input during a handoff takes the packet path and
            // reaches the client in a later worker message.
            tunnelUpstreamPayload(t->prev,
                                  tunnelchainGetWorkerPacketLine(t->chain, 0),
                                  makeInnerPacket(getCurrentWorkerBufferPool(), id));
        }
        return kInputReady;
    }
    ++carrier_sends;
    if (carrier_sends == 1)
    {
        twfRequire(wireguardGetMessageType(sbufGetRawPtr(packet), sbufGetLength(packet)) ==
                       MESSAGE_HANDSHAKE_INITIATION,
                   "the first carrier payload was not a WireGuard handshake");
        tunnelPrevDownstreamPayload(t, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    }
    lineReuseBuffer(line, packet);
    if (replace_on_send)
    {
        replace_on_send = false;
        tunnelCloseFrom(t, line);
        wireguardclient_tstate_t *state = tunnelGetState(t->prev);
        now_millis += 400;
        twfRequire(state->carrier == line && ! lineCanStartWork(line, t),
                   "old carrier was reused before its queued Finish");
    }
    return kInputReady;
}
static void carrierFinish(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
}

static bool captureHandshakeResponse(void *context, sbuf_t *packet, wireguard_peer_t *peer, const ip_addr_t *ip,
                                     uint16_t port)
{
    discard context;
    discard peer;
    discard ip;
    discard port;
    twfRequire(remote_response == NULL &&
                   wireguardGetMessageType(sbufGetRawPtr(packet), sbufGetLength(packet)) == MESSAGE_HANDSHAKE_RESPONSE,
               "remote peer did not produce exactly one handshake response");
    remote_response = packet;
    return true;
}

static void receiveInnerPacket(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    discard context;
    discard peer;
    twfRequire(sbufGetLength(packet) == 21 && delivered_count < ARRAY_SIZE(delivered_ids),
               "remote peer received an unexpected inner packet");
    delivered_ids[delivered_count++] = (char) sbufGetRawPtr(packet)[20];
    reuseBuffer(packet);
}

static void setUpRemotePeer(void)
{
    twfRequire(ipaddr_aton("192.0.2.1", &carrier_source), "test carrier source address is invalid");
    const wireguard_callbacks_t callbacks = {.output = captureHandshakeResponse, .inner = receiveInnerPacket};
    twfRequire(wireguardCommonInit(&remote_engine, "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=", NULL, callbacks),
               "remote peer could not initialize");
    cJSON *settings =
        cJSON_Parse("{\"publickey\":\"dDUfRvZSDy8jZBsB4kQflTO+iwlLbR+jgb840fumqUM=\",\"allowedips\":\"10.1.0.1/32\"}");
    size_t index;
    twfRequire(wireguardCommonAddConfiguredPeer(&remote_engine, settings, &index), "remote peer configuration failed");
    cJSON_Delete(settings);
}

static void settleFeedback(void)
{
    // Permit both reverse callbacks and the client continuation to run.
    const uint32_t now = now_millis;
    for (unsigned i = 0; i < 5; ++i)
        discard wloopProcessEvents(getCurrentWorkerLoop(), 0);
    setTime(now);
}

static void finishHandshake(wireguardclient_tstate_t *state)
{
    sbuf_t *response = remote_response;
    twfRequire(response != NULL, "remote peer did not return a handshake response");
    remote_response = NULL;
    tunnelPrevDownstreamPayload(state->tunnel->next, state->carrier, response);
    settleFeedback();
    twfRequire(wireguardCommonPeerCanSend(state->engine.first_peer), "handshake did not install a usable key");
}

static void renewKey(wireguardclient_tstate_t *state)
{
    /* A fresh packet can already have started the exchange. */
    if (remote_response == NULL)
        twfRequire(wireguardifStartHandshake(&state->engine, state->engine.first_peer, true) == ERR_OK,
                   "client could not send a new handshake");
    finishHandshake(state);
}

static void expectPending(const wireguardclient_tstate_t *state, unsigned count, size_t charge, const char *message)
{
    twfRequire(state->pending_count == count && state->pending_charge == charge, message);
}

static void expectDelivery(const wireguardclient_tstate_t *state, const char *ids)
{
    expectPending(state, 0, 0, "delivered or expired packets left pending queue charge");
    twfRequire(delivered_count == strlen(ids) && memoryEqual(delivered_ids, ids, delivered_count),
               "remote peer received missing, duplicate, stale or out-of-order packets");
    delivered_count = 0;
    twfRequireNoLeakedBuffers();
}

static void testCrossWorkerPendingDiscard(tos_worker_env_t *environment, wireguardclient_tstate_t *state)
{
    twfRequireNoLeakedBuffers();
    const uint32_t expiry = now_millis + REKEY_ATTEMPT_TIME * 1000U;
    const unsigned limit  = ARRAY_SIZE(state->pending);
    tunnel_t      *client = state->tunnel;
    line_t        *input  = tunnelchainGetWorkerPacketLine(client->chain, 1);
    size_t         charge = 0;

    testWorkerBindWID(1);
    for (unsigned i = 0; i < limit; ++i)
    {
        sbuf_t *packet = makeInnerPacket(lineGetBufferPool(input), 'q');
        charge += sbufGetAllocationCharge(packet);
        tunnelUpstreamPayload(client, input, packet);
    }
    testWorkerBindWID(0);
    expectPending(state, 0, 0, "worker 1 modified the pending queue before owner dispatch");
    twfRequire(atomicLoad(&state->dispatch.count) == limit, "worker 0 did not receive every cross-worker submission");
    tosPumpWorker(environment, 0);
    expectPending(state, limit, charge, "worker 0 did not retain the worker-1 packets with their allocation charges");

    setTime(expiry - 1U);
    testWorkerBindWID(1);
    sbuf_t *excess            = makeInnerPacket(lineGetBufferPool(input), 'r');
    expected_refused_packet   = (uintptr_t) excess;
    expected_refused_recycles = 0;
    tunnelUpstreamPayload(client, input, excess);
    testWorkerBindWID(0);
    expected_recycle_pool = environment->pools[0];
    tosPumpWorker(environment, 0);
    expectPending(state, limit, charge, "full queue admitted a fresh packet");
    twfRequire(expected_refused_recycles == 1, "full queue did not recycle the refused packet once");
    twfRequire(atomicLoad(&state->dispatch.count) == 0 && atomicLoad(&state->dispatch.bytes) == 0,
               "owner dispatch retained accounting after full-queue refusal");

    setTime(expiry);
    const uint32_t recycles_before_expiry = twfRecycleCount();
    wireguardclientFlushPending(state);
    expected_recycle_pool = NULL;
    expectPending(state, 0, 0, "expired worker-1 packets retained queue accounting");
    twfRequireEqualU32(twfRecycleCount() - recycles_before_expiry, limit, "expiry did not recycle every packet once");
    twfRequireNoLeakedBuffers();

    twfRequire(kClientPendingMaxPackets == 128U && kClientPendingMaxBytes == 1024U * 1024U,
               "unexpected client pending FIFO limits");
    const uint32_t byte_expiry     = now_millis + REKEY_ATTEMPT_TIME * 1000U;
    size_t         byte_charge     = 0;
    unsigned       retained_large  = 0;
    sbuf_t        *overflow        = NULL;
    size_t         overflow_charge = 0;
    testWorkerBindWID(1);
    buffer_pool_t *worker1_pool = lineGetBufferPool(input);
    const uint16_t pad_left     = bufferpoolGetLargeBufferPadding(worker1_pool);
    while (retained_large < ARRAY_SIZE(state->pending))
    {
        sbuf_t      *packet        = makeInnerPacketIn(bufferpoolGetBestFit(worker1_pool, 256U * 1024U, pad_left),
                                           (char) ('A' + retained_large));
        const size_t packet_charge = sbufGetAllocationCharge(packet);
        if (byte_charge + packet_charge > kClientPendingMaxBytes)
        {
            overflow        = packet;
            overflow_charge = packet_charge;
            break;
        }
        byte_charge += packet_charge;
        ++retained_large;
        tunnelUpstreamPayload(client, input, packet);
    }
    testWorkerBindWID(0);
    twfRequire(overflow != NULL && retained_large >= 3U && retained_large < ARRAY_SIZE(state->pending) &&
                   byte_charge <= kClientPendingMaxBytes && byte_charge + overflow_charge > kClientPendingMaxBytes &&
                   atomicLoad(&state->dispatch.count) == retained_large &&
                   (size_t) atomicLoad(&state->dispatch.bytes) < kWireGuardDispatchMaxBytes,
               "large allocations failed to saturate client byte limit independently of packet limit");
    tosPumpWorker(environment, 0);
    expectPending(state,
                  retained_large,
                  byte_charge,
                  "worker 0 did not retain the large-allocation packets up to the byte limit");
    const unsigned saved_head   = state->pending_head;
    const uint32_t saved_demand = state->pending_demand_millis;

    setTime(byte_expiry - 1U);
    testWorkerBindWID(1);
    expected_refused_packet   = (uintptr_t) overflow;
    expected_refused_recycles = 0;
    tunnelUpstreamPayload(client, input, overflow);
    testWorkerBindWID(0);
    expected_recycle_pool = environment->pools[0];
    tosPumpWorker(environment, 0);
    twfRequire(expected_refused_recycles == 1 &&
                   ! twfLedgerContains(g_twf_buffers.live, g_twf_buffers.live_count, overflow),
               "worker 0 did not recycle the byte-refused packet once");
    expected_refused_packet = 0;
    expectPending(state, retained_large, byte_charge, "byte-full queue modified retained count or charge");
    twfRequire(state->pending_head == saved_head && state->pending_demand_millis == saved_demand,
               "byte-full refusal shifted FIFO head or renewed demand deadline");
    for (unsigned i = 0; i < retained_large; ++i)
    {
        const sbuf_t *retained = state->pending[(state->pending_head + i) % ARRAY_SIZE(state->pending)];
        twfRequire(retained != NULL && sbufGetLength(retained) == 21 &&
                       sbufGetRawPtr(retained)[20] == (uint8_t) ('A' + i),
                   "byte-full queue altered retained FIFO order");
    }
    twfRequire(atomicLoad(&state->dispatch.count) == 0 && (size_t) atomicLoad(&state->dispatch.bytes) == 0,
               "owner dispatch retained accounting after byte-limit refusal");

    setTime(byte_expiry);
    const uint32_t recycles_byte_expiry = twfRecycleCount();
    wireguardclientFlushPending(state);
    expected_recycle_pool = NULL;
    expectPending(state, 0, 0, "expired byte-limited packets retained queue accounting");
    twfRequireEqualU32(twfRecycleCount() - recycles_byte_expiry,
                       retained_large,
                       "byte-limit expiry did not recycle every packet once");
    twfRequire(atomicLoad(&state->dispatch.count) == 0 && (size_t) atomicLoad(&state->dispatch.bytes) == 0,
               "owner dispatch retained accounting after byte-limit expiry");
    twfRequireNoLeakedBuffers();
}

static void testCarrierRetry(wireguardclient_tstate_t *state)
{
    tunnelCloseFrom(state->tunnel->next, state->carrier);
    setTime(now_millis + REJECT_AFTER_TIME * 1000U);
    refuse_init = true;
    state->timer->cb((wevent_t *) state->timer);
    twfRequire(state->carrier == NULL && ! state->engine.first_peer->curr_keypair.valid,
               "failed carrier creation suppressed key expiry");
    const size_t charge = submitInnerPacket(state->tunnel, 'p');
    expectPending(state, 1, charge, "waiting for a new carrier discarded queued plaintext");
    refuse_init = false;
    setTime(now_millis + 400U);
    state->timer->cb((wevent_t *) state->timer);
    twfRequire(state->carrier != NULL && remote_response != NULL,
               "failed carrier creation consumed the next handshake interval");
    finishHandshake(state);
    expectDelivery(state, "p");

    tunnelCloseFrom(state->tunnel->next, state->carrier);
    const uint32_t retry_base = now_millis + REJECT_AFTER_TIME * 1000U;
    setTime(retry_base);
    wireguardCommonLoop(&state->engine);
    twfRequire(state->carrier == NULL && ! state->engine.first_peer->curr_keypair.valid,
               "key expiry did not clear session before payload retry test");
    refuse_init = true;
    setTime(retry_base + 20U);
    const size_t first_charge = submitInnerPacket(state->tunnel, 'q');
    expectPending(state, 1, first_charge, "failed carrier creation on payload did not queue first packet");
    twfRequire(state->carrier == NULL && remote_response == NULL,
               "failed carrier creation on payload left a carrier or handshake");
    refuse_init = false;
    setTime(retry_base + 400U);
    state->timer->cb((wevent_t *) state->timer);
    twfRequire(state->carrier == NULL && remote_response == NULL,
               "timer retried carrier creation before the 400 ms cooldown");
    expectPending(state, 1, first_charge, "postponed retry timer modified queued plaintext");
    setTime(retry_base + 421U);
    const size_t second_charge = submitInnerPacket(state->tunnel, 'r');
    expectPending(state, 2, first_charge + second_charge, "second packet bypassed or dropped before handshake");
    twfRequire(state->carrier != NULL && remote_response != NULL,
               "payload-driven carrier reopening waited for the next timer before starting handshake");
    finishHandshake(state);
    expectDelivery(state, "qr");
}

static void testPendingExpiry(wireguardclient_tstate_t *state)
{
    const uint32_t    window = REKEY_ATTEMPT_TIME * 1000U;
    wireguard_peer_t *peer   = state->engine.first_peer;

    /* The carrier-only checks above used a sink that never completed the handshake. */
    twfRequire(wireguardifDisconnect(&state->engine, peer->id) == ERR_OK, "could not clear the prior attempt");
    setTime(0);
    state->tunnel->onStart(state->tunnel);
    twfRequire(state->timer != NULL, "client timer setup failed");
    const size_t idle_charge = submitInnerPacket(state->tunnel, 'a');
    twfRequire(remote_response != NULL, "first routable packet waited for the timer before initiating");
    reuseBuffer(remote_response); /* Lose this response so the timer can retry while the queue ages. */
    remote_response = NULL;
    setTime(window - 1U);
    state->timer->cb((wevent_t *) state->timer);
    expectPending(state, 1, idle_charge, "timer expired the idle queue at 89,999 ms");
    setTime(window);
    state->timer->cb((wevent_t *) state->timer);
    expectPending(state, 0, 0, "timer did not expire the idle queue at 90,000 ms");
    finishHandshake(state);
    expectDelivery(state, "");
    testCarrierRetry(state);

    setTime(now_millis + 1000U);
    peer->curr_keypair.sending_valid = false;
    discard submitInnerPacket(state->tunnel, 'b');
    setTime(now_millis + window);
    renewKey(state);
    expectDelivery(state, "");

    setTime(now_millis + 1000U);
    peer->curr_keypair.sending_valid = false;
    discard submitInnerPacket(state->tunnel, 'c');
    setTime(now_millis + window);
    const size_t fresh_charge = submitInnerPacket(state->tunnel, 'd');
    expectPending(state, 1, fresh_charge, "new demand retained packets from an expired queue");
    renewKey(state);
    expectDelivery(state, "d");

    setTime(UINT32_MAX - window / 2);
    peer->curr_keypair.sending_valid = false;
    const size_t first_charge        = submitInnerPacket(state->tunnel, 'e');
    setTime(now_millis + window - 1U);
    const size_t second_charge = submitInnerPacket(state->tunnel, 'f');
    expectPending(state, 2, first_charge + second_charge, "clock wrap expired the queue before 90,000 ms");
    setTime(now_millis + 1U);
    renewKey(state);
    expectDelivery(state, "ef");
}

static void resumePending(void *userdata)
{
    wireguardclient_tstate_t *state = userdata;
    tunnelReleaseUpstreamInput(state->tunnel->next, state->carrier);
    tunnelReleaseUpstreamInput(state->tunnel->next, state->carrier);
    twfRequire(state->pending_count == 3 && delivered_count == 1,
               "pending plaintext escaped inside the Resume callback");
}

static void holdCarrier(tunnel_t *sink, line_t *carrier)
{
    tunnelHoldPressure(sink, carrier, true);
}

static input_result_t resumeBeforeYield(tunnel_t *sink, line_t *carrier, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    twfRequire(sbufGetLength(trigger) == 1 && *sbufGetRawPtr(trigger) == 'R', "unexpected carrier payload");
    lineReuseBuffer(carrier, trigger);
    tunnelReleaseUpstreamInput(sink, carrier);
    for (unsigned i = 0; i < 65; ++i)
        tunnelPrevDownstreamEst(sink, carrier);
    return kInputReady;
}

static size_t packetBetweenCarrierSignals(wireguardclient_tstate_t *state, char id)
{
    /* Process a fresh packet between release and a new hold in one worker batch. */
    line_t   *carrier = state->carrier;
    tunnel_t *client  = state->tunnel;
    twfRequire(lineScheduleTask(carrier, tunnelReleaseUpstreamInput, client->next, NULL) ==
                   kLineTaskSubmitAcceptedAsync,
               "carrier Resume was refused");
    sbuf_t      *fresh  = makeInnerPacket(getCurrentWorkerBufferPool(), id);
    const size_t charge = sbufGetAllocationCharge(fresh);
    tunnelUpstreamPayload(client, tunnelchainGetWorkerPacketLine(client->chain, 0), fresh);
    twfRequire(lineScheduleTask(carrier, holdCarrier, client->next, NULL) == kLineTaskSubmitAcceptedAsync,
               "carrier Pause was refused");
    settleFeedback();
    twfRequire(tunnelConsumerPaused(client, carrier, true) && atomicLoad(&state->dispatch.count) == 0 &&
                   atomicLoad(&state->dispatch.bytes) == 0,
               "worker batch did not settle the packet and final Pause");
    return charge;
}

static void testPausedDrain(wireguardclient_tstate_t *state)
{
    tunnel_t *client  = state->tunnel;
    line_t   *carrier = state->carrier;
    setTime(now_millis + REJECT_AFTER_TIME * 1000U);
    const size_t first  = submitInnerPacket(client, 'm');
    const size_t second = submitInnerPacket(client, 'n');
    tunnelHoldPressure(client->next, carrier, true);
    finishHandshake(state);
    expectPending(state, 2, first + second, "response during Pause consumed retained plaintext");
    const size_t third = submitInnerPacket(client, 'o');
    expectPending(state, 3, first + second + third, "fresh packet bypassed the paused queue");
    twfRequire(delivered_count == 0, "paused carrier transmitted a queued packet");

    // Upgrade the advisory hold to a closed receiver gate. No queued
    // plaintext may be consumed until that same hold is released.
    tunnelHoldUpstreamInput(client->next, carrier);
    pause_on_send = true;
    settleFeedback();
    expectPending(state, 3, first + second + third, "carrier block consumed waiting plaintext");
    twfRequire(tunnelNotifyPending(client, carrier, true, kNotifyWritable | kNotifyDelivery) &&
                   ! tunnelDispatchHasRunnableEntries(carrier),
               "a blocked carrier did not keep a readiness wake");
    tunnelReleaseUpstreamInput(client->next, carrier);
    settleFeedback();
    expectPending(state, 2, second + third, "queued Pause did not stop the queue drain after the first packet");
    const size_t fourth = packetBetweenCarrierSignals(state, 'p');
    expectPending(state, 3, second + third + fourth, "fresh packet bypassed a pending Resume decision");
    twfRequire(delivered_count == 1, "worker batch resumed plaintext through a new Pause");
    wloop_deferred_t release = {0};
    twfRequire(wloopDefer(getCurrentWorkerLoop(), &release, resumePending, state), "Resume callback rejected");
    discard wloopProcessEvents(getCurrentWorkerLoop(), 0);
    twfRequire(! wloopDeferPending(&release) && state->pending_count == 0,
               "settled Resume still required an unrelated loop turn");
    expectDelivery(state, "mnop");
    tunnelHoldPressure(client->next, carrier, true);
    // With no pending work there is no release request. A fresh packet
    // sees the current level even if a later message reinstates the hold.
    discard packetBetweenCarrierSignals(state, 'q');
    expectDelivery(state, "q");
    tunnelReleaseUpstreamInput(client->next, carrier);
    discard packetBetweenCarrierSignals(state, 'r');
    expectDelivery(state, "r");
    tunnelReleaseUpstreamInput(client->next, carrier);
}

static void recordKeyRefusal(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    ++key_refusals;
    wireguardclientEngineCallbacks.key_unavailable(context, packet, peer);
}

static void testKeyRefusal(wireguardclient_tstate_t *state)
{
    const uint32_t       key_lifetime       = REJECT_AFTER_TIME * 1000U;
    wireguard_keypair_t *key                = &state->engine.first_peer->curr_keypair;
    state->engine.callbacks.key_unavailable = recordKeyRefusal;

    setTime(key->keypair_millis + key_lifetime);
    size_t charge = submitInnerPacket(state->tunnel, 'g');
    expectPending(state, 1, charge, "fresh packet was lost with an already-expired key");
    renewKey(state);
    expectDelivery(state, "g");

    setTime(key->keypair_millis + key_lifetime - 1U);
    clock_reads_until_advance = 2; /* Admission, then the engine's key check. */
    advance_clock_to          = now_millis + 1U;
    charge                    = submitInnerPacket(state->tunnel, 'h');
    twfRequire(key_refusals == 1, "fresh packet missed the final key refusal");
    expectPending(state, 1, charge, "fresh packet was lost when its key expired after admission");
    renewKey(state);
    expectDelivery(state, "h");

    setTime(key->keypair_millis + key_lifetime - 1U);
    key->sending_valid = false;
    charge             = submitInnerPacket(state->tunnel, 'i');
    charge += submitInnerPacket(state->tunnel, 'j');
    const uint32_t demand_time = now_millis;
    key->sending_valid         = true;
    clock_reads_until_advance  = 3; /* Queue age, admission, then the engine's key check. */
    advance_clock_to           = now_millis + 1U;
    wireguardclientFlushPending(state);
    twfRequire(key_refusals == 2, "queue head missed the final key refusal");
    expectPending(state, 2, charge, "final key refusal lost or double-charged the queue head");
    twfRequire(state->pending_demand_millis == demand_time, "restoring the queue head renewed its deadline");
    renewKey(state);
    expectDelivery(state, "ij");

    setTime(key->keypair_millis + key_lifetime - 1U);
    nested_packet_id = 'l';
    charge           = submitInnerPacket(state->tunnel, 'k');
    twfRequire(key_refusals == 2 && atomicLoad(&state->dispatch.count) == 1, "fresh packet bypassed its worker");
    clock_reads_until_advance = 2; // The new arrival's admission, then the final key check.
    advance_clock_to          = now_millis + 1U;
    discard wloopProcessEvents(getCurrentWorkerLoop(), 0);
    twfRequire(key_refusals == 3, "packet arriving during handoff missed the final key refusal");
    expectPending(state, 1, charge, "nested key refusal escaped its send or charged the wrong packet");
    renewKey(state);
    expectDelivery(state, "kl");
    state->engine.callbacks.key_unavailable = wireguardclientEngineCallbacks.key_unavailable;
}

static void testClientEndpoint(node_t *node)
{
    static const struct
    {
        const char *text;
        uint16_t    port;
        uint8_t     family;
    } cases[] = {
        {"[2001:db8::1]:443", 443, IPADDR_TYPE_V6},
        {"192.0.2.1:443", 443, IPADDR_TYPE_V4},
        {"vpn.example.com:443", 443, IPADDR_TYPE_ANY},
        {"192.0.2.1:1", 1, IPADDR_TYPE_V4},
        {"[::1]:65535", 65535, IPADDR_TYPE_V6},
        {.text = "2001:db8::1:443"},
        {.text = "[2001:db8::1:443"},
        {.text = "2001:db8::1]:443"},
        {.text = "vpn[.example.com:443"},
        {.text = "[2001:db8::1]extra:443"},
        {.text = "[2001:db8::1x]:443"},
        {.text = "[vpn.example.com]:443"},
        {.text = "[192.0.2.1]:443"},
        {.text = ":443"},
        {.text = "vpn.example.com:"},
        {.text = "vpn.example.com:0"},
        {.text = "vpn.example.com:65536"},
        {.text = "vpn.example.com:+443"},
        {.text = "vpn.example.com: 443"},
        {.text = "vpn.example.com:443 "},
        {.text = "vpn.example.com:443x"},
    };
    cJSON *peers    = cJSON_GetObjectItemCaseSensitive(node->node_settings_json, "peers");
    cJSON *endpoint = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(peers, 0), "endpoint");
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        twfRequire(cJSON_SetValuestring(endpoint, cases[i].text) != NULL, "could not set test endpoint");
        tunnel_t *client = node->createHandle(node);
        twfRequire((client != NULL) == (cases[i].port != 0), cases[i].text);
        if (client == NULL)
            continue;

        const wireguardclient_tstate_t *state = tunnelGetState(client);
        twfRequireEqualU32(state->endpoint.port, cases[i].port, "client endpoint port");
        if (cases[i].family == IPADDR_TYPE_ANY)
        {
            twfRequire(addresscontextIsDomain(&state->endpoint) && ! state->endpoint.domain_resolved,
                       "client endpoint should remain an unresolved hostname");
            twfRequireEqualText(state->endpoint.domain, "vpn.example.com", "client endpoint hostname");
        }
        else
        {
            twfRequire(addresscontextIsIpType(&state->endpoint), "client endpoint should be an IP address");
            twfRequireEqualU32(state->endpoint.ip_address.type, cases[i].family, "client endpoint IP family");
        }
        client->onDestroy(client, wwLifecycleStartupRollback());
    }
    twfRequire(cJSON_SetValuestring(endpoint, "127.0.0.1:51820") != NULL, "could not restore carrier test endpoint");
}

static void testClientMtu(node_t *node)
{
    static const struct
    {
        const char *json;
        uint16_t    expected;
    } cases[] = {{NULL, 1280}, {"68", 68}, {"65535", 65535}, {"67", 0}, {"65536", 0}, {"1420.5", 0}, {"\"1420\"", 0}};
    CORE_DEFAULT_MTU = 1280;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        if (cases[i].json != NULL)
            cJSON_AddItemToObject(node->node_settings_json, "mtu", cJSON_Parse(cases[i].json));
        tunnel_t *client = node->createHandle(node);
        twfRequire((client != NULL) == (cases[i].expected != 0), "client MTU range or type validation failed");
        if (client != NULL)
        {
            const wireguardclient_tstate_t *state = tunnelGetState(client);
            twfRequireEqualU32(state->engine.padding_mtu, cases[i].expected, "client padding MTU");
            client->onDestroy(client, wwLifecycleStartupRollback());
        }
        cJSON_DeleteItemFromObjectCaseSensitive(node->node_settings_json, "mtu");
    }
}

int main(void)
{
    testCaseSet("wireguard_client_carrier_test");
    twfRequire(userTestRuntimeInitialize(), "runtime crypto setup failed");
    twfRequire(createNetworkLogger(NULL, false) != NULL, "logger setup failed");
    tos_worker_env_t environment;
    testSpliceInventoryInitialize(32);
    tosWorkerEnvSetup(&environment, 2, 8192, kTwfDefaultSmallBufferSize);
    node_t node             = nodeWireGuardClientGet();
    node.node_settings_json = cJSON_Parse("{\"privatekey\":\"0MHoX6RogAEFxKF7c5E84tA1Qy3l9u8IzJfgcVt4B2Y=\","
                                          "\"peers\":[{\"publickey\":\"GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=\","
                                          "\"allowedips\":\"10.1.0.0/24\",\"endpoint\":\"127.0.0.1:51820\"}]}");
    testClientMtu(&node);
    testClientEndpoint(&node);
    CORE_DEFAULT_MTU = 1500;
    tunnel_t *client = node.createHandle(&node);
    twfRequire(client != NULL, "client construction failed");
    wireguardclient_tstate_t *state = tunnelGetState(client);
    twfRequireEqualU32(state->engine.padding_mtu, 1420, "client default padding MTU");
    tunnel_t *sink   = tunnelCreate(NULL, 0, 0);
    sink->fnInitU    = carrierInit;
    sink->fnPayloadU = carrierPayload;
    sink->fnFinishU  = carrierFinish;
    tunnelBind(client, sink);
    tunnel_t       *path[] = {client, sink};
    tunnel_chain_t *chain  = twfChainCreateForWorkers(path, ARRAY_SIZE(path), true, environment.count);
    refuse_init            = true;
    /* The worker sampled its clock before a long callback in the same batch. */
    getCurrentWorkerLoop()->cur_hrtime = 1000000;
    now_millis                         = 1500;
    twfRequire(wireguardclientEnsureCarrier(state) == NULL && state->carrier == NULL && carrier_inits == 1,
               "synchronous rejection leaked its owned normal line");
    now_millis                         = 1899;
    getCurrentWorkerLoop()->cur_hrtime = (uint64_t) now_millis * 1000U;
    twfRequire(wireguardclientEnsureCarrier(state) == NULL && carrier_inits == 1,
               "loop clock refresh shortened the 400 ms retry gap");
    refuse_init     = false;
    pause_init      = true;
    now_millis      = 1900;
    // Exercise the real packet handler. Even on worker 0 it posts an
    // independent job before opening the carrier. Use an unroutable
    // packet so the startup FIFO remains empty until the next test.
    sbuf_t *trigger_open                = makeInnerPacket(environment.pools[0], 'x');
    sbufGetMutablePtr(trigger_open)[16] = 192;
    tunnelUpstreamPayload(client, tunnelchainGetWorkerPacketLine(chain, 0), trigger_open);
    twfRequire(! state->carrier && carrier_inits == 1 && atomicLoad(&state->dispatch.count) == 1,
               "packet delivery opened the carrier inline");
    for (unsigned i = 0; i < 8 && ! state->carrier; ++i)
        discard wloopProcessEvents(getCurrentWorkerLoop(), 0);
    twfRequire(state->carrier != NULL && ! wireguardclientCarrierWritable(state) &&
                   lineRunnableEventCount(state->carrier) != 0,
               "queued carrier skipped pending feedback");
    settleFeedback();
    line_t *first = state->carrier;
    twfRequire(first != NULL && tunnelConsumerPaused(client, first, true) &&
                   ! tunnelNotifyPending(client, first, true, kNotifyWritable | kNotifyDelivery),
               "carrier did not recover after rejection");
    const uint64_t first_carrier_id = state->carrier_id;
    twfRequire(first_carrier_id != 0, "carrier cookie identity is absent");
    for (unsigned i = 0; i < ARRAY_SIZE(state->pending); ++i)
    {
        sbuf_t *unroutable                = makeInnerPacket(environment.pools[0], 'x');
        sbufGetMutablePtr(unroutable)[16] = 192;
        wireguardclientSendInner(client, unroutable, NULL);
    }
    expectPending(state, 0, 0, "packets outside allowedips occupied the startup queue");
    discard submitInnerPacket(client, 'a');
    twfRequire(state->pending_count == 1 && carrier_sends == 0, "inner packets escaped before the WireGuard handshake");

    twfRequire(! state->engine.callbacks.output(state, bufferpoolGetSmallBuffer(environment.pools[0]), NULL, NULL, 0) &&
                   carrier_sends == 0,
               "Pause during Init did not suppress carrier output");
    tunnelReleaseUpstreamInput(sink, first);
    state->engine.first_peer->active = true;
    wireguardCommonLoop(&state->engine);
    twfRequire(carrier_sends == 1, "WireGuard handshake did not start before Est");
    twfRequire(carrier_receives == 1 && received_carrier_id == first_carrier_id,
               "handshake reply before Est failed on the exact carrier with a nonnumeric endpoint");
    twfRequire(state->pending_count == 1 && ! wireguardCommonPeerCanSend(state->engine.first_peer),
               "carrier output bypassed the WireGuard key gate");

    lineRef(first);
    tunnelHoldPressure(sink, first, true);
    tunnelPrevDownstreamEst(sink, first);
    tunnelPrevDownstreamEst(sink, first);
    twfRequire(! state->engine.callbacks.output(state, bufferpoolGetSmallBuffer(environment.pools[0]), NULL, NULL, 0) &&
                   carrier_sends == 1,
               "late or repeated Est admitted writes on a paused carrier");
    tunnelReleaseUpstreamInput(sink, first);
    twfRequire(lineScheduleTaskWithBuf(
                   first, tunnelPrevDownstreamPayload, sink, bufferpoolGetSmallBuffer(environment.pools[0]), NULL) ==
                   kLineTaskSubmitAcceptedAsync,
               "old carrier reply was refused while its line was live");
    replace_on_send = true;
    twfRequire(state->engine.callbacks.output(state, bufferpoolGetSmallBuffer(environment.pools[0]), NULL, NULL, 0) &&
                   carrier_sends == 2 && state->carrier == NULL,
               "old carrier completion did not retire the original slot");
    // A replacement may get feedback before its first send. Its startup
    // frame must arm the readiness wait before any reverse event can run.
    client->fnEstD      = observeInitFeedback;
    check_init_feedback = true;
    twfRequire(wireguardclientEnsureCarrier(state) != NULL && state->carrier != first && ! check_init_feedback &&
                   wireguardclientCarrierWritable(state),
               "replacement did not settle Init feedback before becoming writable");
    twfRequire(state->carrier_id != first_carrier_id && state->carrier_id != 0,
               "replacement carrier reused a cookie identity");
    twfRequire(! lineIsAlive(first), "old carrier Finish returned with a live normal line");
    tosPumpWorker(&environment, 0);
    twfRequire(carrier_receives == 1, "queued old carrier reply reached the current protocol engine");
    twfReleaseObservedLine(first);
    line_t *replacement = state->carrier;
    tunnelDownstreamPayload(client, replacement, bufferpoolGetSmallBuffer(environment.pools[0]));
    twfRequire(carrier_receives == 2 && received_carrier_id == state->carrier_id,
               "replacement carrier did not use its own cookie identity");
    wireguardclientDiscardPending(state);
    testCrossWorkerPendingDiscard(&environment, state);
    setUpRemotePeer();
    testPendingExpiry(state);
    testKeyRefusal(state);
    for (pause_events = 63; pause_events <= 65; ++pause_events)
        testPausedDrain(state);
    replacement = state->carrier;
    tunnelHoldPressure(sink, replacement, true);
    discard submitInnerPacket(client, 'z');
    /* Leave a real suffix of the carrier's batch for quiescence to cancel.
     * A lone Resume can now service demand at its own outer return. */
    sink->fnPayloadU = resumeBeforeYield;
    sbuf_t *trigger  = bufferpoolGetSmallBuffer(lineGetBufferPool(replacement));
    sbufSetLength(trigger, 1);
    *sbufGetMutablePtr(trigger) = 'R';
    tunnelNextUpstreamPayload(client, replacement, trigger);
    twfRequire(state->pending_count == 1 &&
                   tunnelNotifyPending(client, replacement, true, kNotifyWritable | kNotifyDelivery) &&
                   lineRunnableEventCount(replacement) != 0,
               "queued Resume did not wait for outstanding feedback");
    wireguardDeviceDestroy(&remote_engine);
    client->onQuiesceRequest(client, wwLifecycleProcessShutdown());
    twfBeginWorkerQuiesce(getCurrentWorker());
    client->onWorkerQuiesce(client, 0, wwLifecycleProcessShutdown());
    twfRequire(! tunnelNotifyPending(client, replacement, true, kNotifyWritable | kNotifyDelivery),
               "quiescence retained a carrier continuation");
    twfRequire(! state->engine.callbacks.output(state, bufferpoolGetSmallBuffer(environment.pools[0]), NULL, NULL, 0) &&
                   carrier_sends == 2,
               "quiesced carrier admitted a new write");
    tunnelDownstreamPayload(client, replacement, bufferpoolGetSmallBuffer(environment.pools[0]));
    twfRequire(carrier_receives == 2, "quiesced carrier admitted new input");
    lineRef(replacement);
    twfDrainWorkerDispatch(getCurrentWorker());
    client->onWorkerStop(client, 0, wwLifecycleProcessShutdown());
    twfRequire(! lineIsAlive(replacement) && state->carrier == NULL, "worker drain retained a live normal line");
    twfReleaseObservedLine(replacement);
    client->onWorkerStop(client, 0, wwLifecycleProcessShutdown());
    twfChainDestroy(chain);
    client->onDestroy(client, wwLifecycleProcessShutdown());
    tunnelDestroy(sink);
    cJSON_Delete(node.node_settings_json);
    memoryFree(node.type);
    twfRequireNoLeakedBuffers();
    tosRequireNoProcessApiCall();
    tosWorkerEnvTeardown(&environment);
    for (wid_t wid = 0; wid < environment.count; ++wid)
    {
        threadsafegenericpoolDestroy(environment.wios_pools[wid]);
        master_pool_t *masters[] = {environment.large_masters[wid],
                                    environment.medium_masters[wid],
                                    environment.small_masters[wid],
                                    environment.splice_masters[wid]};
        for (size_t i = 0; i < ARRAY_SIZE(masters); ++i)
        {
            masterpoolMakeEmpty(masters[i]);
            masterpoolDestroy(masters[i]);
        }
    }
    masterpoolMakeEmpty(environment.message_master);
    masterpoolDestroy(environment.message_master);
    masterpoolMakeEmpty(environment.wios_master);
    masterpoolDestroy(environment.wios_master);
    GSTATE.masterpool_messages = NULL;
    networkloggerDestroy();
    userTestRuntimeCleanup();
    return 0;
}
