#include "WireGuardServer/structure.h"

typedef struct send_s
{
    ingress_t *ingress;
    uint64_t   epoch;
} send_t;

static void releaseSend(void *argument)
{
    send_t *send = argument;
    wireguardserverIngressRelease(send->ingress);
    memoryFree(send);
}

static bool stillAuthorized(server_t *state, const ingress_t *ingress, uint64_t epoch)
{
    if (epoch == 0)
        return ingress != NULL; // Cookie response to the exact receiving endpoint.
    authenticationclient_wireguard_authorization_t expected = {0};
    uint8_t                                        key[32]  = {0};
    mutexLock(&state->bindings_lock);
    const binding_t *binding = wireguardserverBindingByEpoch(state, epoch);
    bool             valid = wireguardserverBindingCurrent(binding) && (ingress == NULL || binding->ingress == ingress);
    if (valid && state->connection)
    {
        expected.handle     = binding->authorization.handle;
        expected.network    = binding->authorization.network;
        expected.mask       = binding->authorization.mask;
        expected.continuity = binding->authorization.continuity;
        memoryCopy(key, binding->public_key, sizeof(key));
    }
    mutexUnlock(&state->bindings_lock);
    if (! valid || ! state->connection)
        return valid;
    valid = authenticationclientWireGuardAuthorizationMatches(
        state->auth, key, &expected.handle, expected.continuity, &expected.network, &expected.mask);
    mutexLock(&state->bindings_lock);
    binding = wireguardserverBindingByEpoch(state, epoch);
    valid   = valid && wireguardserverBindingCurrent(binding) && (ingress == NULL || binding->ingress == ingress);
    mutexUnlock(&state->bindings_lock);
    return valid;
}

static line_t *outputLine(server_t *state, ingress_t *ingress)
{
    if (! atomicLoad(&state->dispatch.open))
        return NULL;
    if (ingress == NULL)
        return tunnelchainGetWorkerPacketLine(state->tunnel->chain, 0);
    assert(currentThreadOwnsWorker(ingress->worker));
    line_t *line = ingress->line;
    if (line == NULL || atomicLoad(&ingress->closing) || ! lineCanStartWork(line, state->tunnel) ||
        ! tunnelCanSend(state->tunnel, line, false))
        return NULL;
    const server_line_t *slot = lineGetState(line, state->tunnel);
    return slot->ingress == ingress ? line : NULL;
}

static void publish(server_t *state, ingress_t *ingress, uint64_t epoch, line_t *line, sbuf_t *packet, bool delayed)
{
    // Fresh inner input was authenticated by the engine in this same call.
    if ((ingress != NULL || delayed) && ! stillAuthorized(state, ingress, epoch))
    {
        sbufDestroy(packet);
        return;
    }
    if (ingress == NULL)
    {
        lineDeliverPayload(line, tunnelNextUpstreamPayload, state->tunnel, packet);
        return;
    }
    // A hold after worker admission leaves this accepted datagram in flight.
    // The ingress holds the line until Finish. A receiver's close cannot
    // reach that slot until this worker job or output wake has returned.
    tunnelPrevDownstreamPayload(state->tunnel, line, packet);
}

static wireguardserver_delivery_t takeOutput(wireguardserver_queue_t *queue)
{
    wireguardserver_delivery_t item = wireguardserver_fifo_t_pull(&queue->pending);
    wireguardDispatchRelease(&queue->state->dispatch, item.charge);
    return item;
}

static void releaseOutputStorage(wireguardserver_queue_t *queue)
{
    wireguardserver_fifo_t_take(&queue->pending, wireguardserver_fifo_t_init());
}

static bool scheduleOutput(wireguardserver_queue_t *queue)
{
    if (! queue->ingress)
        return wloopDefer(getCurrentWorkerLoop(), &queue->packet_wake, wireguardserverFlushOutput, queue);
    return tunnelDefer(queue->state->tunnel,
                       queue->ingress->line,
                       &queue->ingress_wake,
                       kTunnelWakeOrdinary,
                       wireguardserverFlushOutput,
                       queue);
}

void wireguardserverDiscardOutput(wireguardserver_queue_t *queue)
{
    if (queue->ingress)
        tunnelWakeCancel(&queue->ingress_wake);
    else if (wloopDeferPending(&queue->packet_wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &queue->packet_wake);
    while (! wireguardserver_fifo_t_is_empty(&queue->pending))
        sbufDestroy(takeOutput(queue).packet);
    releaseOutputStorage(queue);
}

void wireguardserverFlushOutput(void *userdata)
{
    enum
    {
        kOutputTurn = 64
    };
    wireguardserver_queue_t *queue   = userdata;
    server_t                *state   = queue->state;
    ingress_t               *ingress = queue->ingress;
    for (unsigned i = 0; i < kOutputTurn && ! wireguardserver_fifo_t_is_empty(&queue->pending); ++i)
    {
        line_t *line = outputLine(state, ingress);
        if (line == NULL)
        {
            wireguardserverDiscardOutput(queue);
            return;
        }
        /* Keep the binding epoch and reservation in this ingress FIFO
         * until the receiver opens. Recheck authority at that handoff. */
        if (ingress != NULL)
        {
            const bool blocked = tunnelNeighborPayloadBlocked(state->tunnel, line, false);
            if (blocked || tunnelDeliveryPending(line, false))
            {
                const bool waiting = blocked ? tunnelNotifyGateOpen(state->tunnel, line, false, false)
                                             : tunnelNotifyDelivery(state->tunnel, line, false, false);
                if (! waiting)
                    wireguardserverDiscardOutput(queue);
                return;
            }
        }
        else if (! tunnelDispatchCanStartBatch(line))
            break;
        const wireguardserver_delivery_t item = takeOutput(queue);
        publish(state, ingress, item.epoch, line, item.packet, true);
    }
    if (wireguardserver_fifo_t_is_empty(&queue->pending))
    {
        // Only the single worker-0 packet queue keeps storage between bursts.
        if (ingress != NULL)
            releaseOutputStorage(queue);
    }
    else if (! scheduleOutput(queue))
        wireguardserverDiscardOutput(queue);
}

static void offerOutput(server_t *state, ingress_t *ingress, uint64_t epoch, sbuf_t *packet)
{
    line_t *line = outputLine(state, ingress);
    if (line == NULL)
        goto refuse;
    wireguardserver_queue_t *queue = ingress == NULL ? &state->packet_output : &ingress->output;
    const bool               empty = wireguardserver_fifo_t_is_empty(&queue->pending);
    if (empty && tunnelDispatchCanStartBatch(line) &&
        (ingress == NULL ||
         (! tunnelPayloadPending(line, false) && ! tunnelNeighborPayloadBlocked(state->tunnel, line, false))))
    {
        publish(state, ingress, epoch, line, packet, false);
        return;
    }

    const size_t allocation = sbufGetAllocationCharge(packet);
    if (allocation > kWireGuardDispatchMaxBytes - sizeof(wireguardserver_delivery_t))
        goto refuse;
    const size_t charge = allocation + sizeof(wireguardserver_delivery_t);
    if (! wireguardDispatchReserve(&state->dispatch, charge))
        goto refuse;
    if (empty)
    {
        queue->state   = state;
        queue->ingress = ingress;
        if (! scheduleOutput(queue))
        {
            wireguardDispatchRelease(&state->dispatch, charge);
            goto refuse;
        }
    }
    wireguardserver_fifo_t_push(&queue->pending,
                                (wireguardserver_delivery_t) {.epoch = epoch, .packet = packet, .charge = charge});
    return;
refuse:
    sbufDestroy(packet);
}

typedef struct
{
    send_t *send;
    sbuf_t *packet;
} ingress_output_t;

static void offerIngressOutput(void *userdata)
{
    const ingress_output_t *output = userdata;
    const send_t           *send   = output->send;
    offerOutput(tunnelGetState(send->ingress->owner), send->ingress, send->epoch, output->packet);
}

static void sendOnIngress(tunnel_t *t, sbuf_t *packet, void *argument)
{
    send_t *send = argument;
    line_t          *line   = send->ingress->line;
    ingress_output_t output = {send, packet};
    if (! line || ! tunnelRunRoot(t, line, offerIngressOutput, &output))
        sbufDestroy(packet);
}

bool wireguardserverOutput(void *context, sbuf_t *packet, wireguard_peer_t *selected_peer, const ip_addr_t *ip,
                           uint16_t port)
{
    server_t  *state    = context;
    ingress_t *ingress  = NULL;
    send_t     snapshot = {0};
    if (selected_peer != NULL && selected_peer->valid)
    {
        binding_t *binding = selected_peer->context;
        if (wireguardserverBindingCurrent(binding) && ipAddrCmp(&selected_peer->ip, ip) && selected_peer->port == port)
        {
            ingress        = binding->ingress;
            snapshot.epoch = binding->epoch;
        }
    }
    if (ingress == NULL && state->receiving != NULL && ipAddrCmp(&state->receiving->ip, ip) &&
        state->receiving->port == port)
        ingress = state->receiving;
    if (ingress == NULL || ! wireguardserverIngressAvailable(ingress, true))
    {
        /* In-place encryption can preserve an inner producer's original allocation. */
        sbufDestroy(packet);
        return false;
    }
    send_t *send  = memoryAllocate(sizeof(*send));
    *send         = snapshot;
    send->ingress = ingress;
    wireguardserverIngressRetain(ingress);
    return wireguardDispatch(
        &state->dispatch, ingress->worker, state->tunnel, packet, send, sendOnIngress, releaseSend);
}

void wireguardserverInner(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    const binding_t *binding = peer->context;
    offerOutput(context, NULL, binding->epoch, packet);
}
