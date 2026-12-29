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
    /* Request carrier readiness even with a valid key. A blocked fresh
     * packet just became the first FIFO entry. Only the timer owns retries. */
    if (state->pending_count != 0 && wireguardclientReadyForData(state) && ! peer->curr_keypair.valid &&
        ! peer->retry_handshake)
        discard wireguardifStartHandshake(&state->engine, peer, false);
}

void wireguardclientFlushPending(wireguardclient_tstate_t *state)
{
    while (state->pending_count > 0)
    {
        discardExpiredPending(state, getTickMS());
        /* A previous handoff can still have queued carrier feedback. */
        if (state->pending_count == 0 || ! wireguardclientReadyForData(state) ||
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

void wireguardclientDiscardPending(wireguardclient_tstate_t *state)
{
    while (state->pending_count > 0)
    {
        reuseBuffer(takePending(state));
    }
}

static bool retainPacket(wireguardclient_tstate_t *state, sbuf_t *packet, bool routed)
{
    const uint32_t now = getTickMS();
    discardExpiredPending(state, now);
    const size_t charge = sbufGetAllocationCharge(packet);
    if (state->pending_count == ARRAY_SIZE(state->pending) || charge > kClientPendingMaxBytes - state->pending_charge ||
        (! routed && wireguardCommonRouteInner(&state->engine, packet) == NULL))
    {
        reuseBuffer(packet);
        return false;
    }
    wireguardQueueBenchOnFifoAdmit(packet);
    state->pending[(state->pending_head + state->pending_count) % ARRAY_SIZE(state->pending)] = packet;
    ++state->pending_count;
    state->pending_charge += charge;
    state->pending_demand_millis = now;
    return true;
}

typedef struct
{
    wireguardclient_tstate_t *state;
    sbuf_t                   *packet;
    bool                      reopened;
} client_send_t;

static void sendOnCarrier(void *userdata)
{
    client_send_t            *send   = userdata;
    wireguardclient_tstate_t *state  = send->state;
    sbuf_t                   *packet = send->packet;
    wireguardclientFlushPending(state);
    if (send->reopened)
        wireguardclientStartPendingHandshake(state);
    bool routed = false;
    if (LIKELY(state->pending_count == 0 && wireguardclientReadyForData(state) &&
               wireguardCommonPeerCanSend(state->engine.first_peer)))
    {
        packet = wireguardclientTrySendInner(state, packet);
        if (packet == NULL)
            return;
        routed = true;
    }

    if (retainPacket(state, packet, routed) && state->pending_count == 1)
        wireguardclientStartPendingHandshake(state);
}

void wireguardclientSendInner(tunnel_t *t, sbuf_t *packet, void *argument)
{
    discard                   argument;
    wireguardclient_tstate_t *state    = tunnelGetState(t);
    const bool                reopened = state->carrier == NULL && wireguardclientEnsureCarrier(state) != NULL;
    client_send_t             send     = {state, packet, reopened};
    // The pending plaintext queue belongs to the client across carriers.
    if (! state->carrier || ! tunnelRunRoot(t, state->carrier, sendOnCarrier, &send))
        discard retainPacket(state, packet, false);
}
