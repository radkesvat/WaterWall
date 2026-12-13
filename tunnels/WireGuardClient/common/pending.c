#include "structure.h"

#ifdef WW_WG_QUEUE_BENCHMARK
void wireguardQueueBenchOnFifoAdmit(const sbuf_t *packet);
void wireguardQueueBenchOnFifoDequeue(const sbuf_t *packet);
void wireguardQueueBenchOnFifoRestore(const sbuf_t *packet);
#else
#define wireguardQueueBenchOnFifoAdmit(packet)   ((void) (packet))
#define wireguardQueueBenchOnFifoDequeue(packet) ((void) (packet))
#define wireguardQueueBenchOnFifoRestore(packet) ((void) (packet))
#endif

static sbuf_t *takePending(wireguardclient_tstate_t *state)
{
    sbuf_t *packet                      = state->pending[state->pending_head];
    state->pending[state->pending_head] = NULL;
    state->pending_head                 = (state->pending_head + 1U) % ARRAY_SIZE(state->pending);
    --state->pending_count;
    state->pending_charge -= sbufGetAllocationCharge(packet);
    return packet;
}

static void restorePendingFront(wireguardclient_tstate_t *state, sbuf_t *packet)
{
    state->pending_head = (state->pending_head + ARRAY_SIZE(state->pending) - 1U) % ARRAY_SIZE(state->pending);
    state->pending[state->pending_head] = packet;
    ++state->pending_count;
    state->pending_charge += sbufGetAllocationCharge(packet);
}

static void discardExpiredPending(wireguardclient_tstate_t *state, uint32_t now)
{
    if (state->pending_count > 0 && now - state->pending_demand_millis >= REKEY_ATTEMPT_TIME * 1000U)
        wireguardclientDiscardPending(state);
}

void wireguardclientStartPendingHandshake(wireguardclient_tstate_t *state)
{
    wireguard_peer_t *peer = state->engine.first_peer;
    /* A queued packet can start the first attempt. Only the protocol timer owns retries. */
    if (state->pending_count != 0 && ! peer->curr_keypair.valid && ! peer->retry_handshake &&
        wireguardclientCarrierWritable(state))
        discard wireguardifStartHandshake(&state->engine, peer, false);
}

static void drainPending(wireguardclient_tstate_t *state)
{
    while (state->pending_count > 0)
    {
        discardExpiredPending(state, getTickMS());
        /* Every handoff can synchronously pause, close or replace the carrier. */
        if (state->pending_count == 0 || ! wireguardclientCarrierWritable(state) ||
            ! wireguardCommonPeerCanSend(state->engine.first_peer))
            return;

        sbuf_t *queued = takePending(state);
        wireguardQueueBenchOnFifoDequeue(queued);
        sbuf_t *packet = wireguardclientTrySendInner(state, queued);
        if (packet != NULL)
        {
            wireguardQueueBenchOnFifoRestore(packet);
            restorePendingFront(state, packet);
            return;
        }
    }
}

void wireguardclientFlushPending(wireguardclient_tstate_t *state)
{
    if (state->pending_count == 0 || state->flushing)
        return;
    state->flushing = true;
    drainPending(state);
    state->flushing = false;
}

void wireguardclientDiscardPending(wireguardclient_tstate_t *state)
{
    while (state->pending_count > 0)
    {
        reuseBuffer(takePending(state));
    }
}

void wireguardclientSendInner(tunnel_t *t, sbuf_t *packet, void *argument)
{
    discard argument;

    wireguardclient_tstate_t *state = tunnelGetState(t);

    const bool carrier_reopened = state->carrier == NULL && wireguardclientEnsureCarrier(state) != NULL;
    wireguardclientFlushPending(state);
    if (carrier_reopened)
        wireguardclientStartPendingHandshake(state);
    bool routed = false;
    if (LIKELY(state->pending_count == 0 && wireguardclientCarrierWritable(state) &&
               wireguardCommonPeerCanSend(state->engine.first_peer)))
    {
        packet = wireguardclientTrySendInner(state, packet);
        if (packet == NULL)
            return;
        routed = true;
    }

    const uint32_t now = getTickMS();
    discardExpiredPending(state, now);
    const size_t charge = sbufGetAllocationCharge(packet);
    if (state->pending_count == ARRAY_SIZE(state->pending) || charge > kClientPendingMaxBytes - state->pending_charge ||
        (! routed && wireguardCommonRouteInner(&state->engine, packet) == NULL))
    {
        reuseBuffer(packet);
        return;
    }
    wireguardQueueBenchOnFifoAdmit(packet);
    state->pending[(state->pending_head + state->pending_count) % ARRAY_SIZE(state->pending)] = packet;
    ++state->pending_count;
    state->pending_charge += charge;
    state->pending_demand_millis = now;
    if (state->pending_count == 1)
        wireguardclientStartPendingHandshake(state);
}
