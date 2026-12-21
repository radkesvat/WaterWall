#include "WireGuardServer/structure.h"
#include "routed_payload.h"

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

/* A send post may arrive while earlier dispatcher events are pending.
 * Keep the authorization epoch until the actual independent handoff. The
 * queue belongs to the ingress owner, or worker 0 for the packet edge. */
struct wireguardserver_delivery_s
{
    wireguardserver_delivery_t *next;
    server_t                   *state;
    ingress_t                  *ingress;
    sbuf_t                     *packet;
    uint64_t                    epoch;
    size_t                      charge;
};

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
    if (line == NULL || atomicLoad(&ingress->closing) || ! lineCanStartWork(line, state->tunnel))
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
        // Inner IP packets have their own route, independent of the outer UDP peer.
        lineDeliverPayloadSnapshot(line, tunnelNextUpstreamPayload, state->tunnel, packet, NULL);
        return;
    }
    // A Pause after worker admission leaves this accepted datagram in flight.
    // The ingress holds the line until Finish. A receiver's close cannot
    // reach that slot until this worker job or output wake has returned.
    routing_context_t route = routingcontextSnapshot(&ingress->route);
    lineDeliverPayloadSnapshot(line, tunnelPrevDownstreamPayload, state->tunnel, packet, &route);
}

static wireguardserver_delivery_t *takeOutput(wireguardserver_queue_t *queue)
{
    wireguardserver_delivery_t *item = queue->head;
    queue->head                      = item->next;
    if (queue->head == NULL)
        queue->tail = NULL;
    wireguardDispatchRelease(&item->state->dispatch, item->charge);
    return item;
}

void wireguardserverDiscardOutput(wireguardserver_queue_t *queue)
{
    tunnelCancelFeedback(&queue->writable);
    if (wloopDeferPending(&queue->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &queue->wake);
    while (queue->head != NULL)
    {
        wireguardserver_delivery_t *item = takeOutput(queue);
        sbufDestroy(item->packet);
        memoryFree(item);
    }
}

static void flushOutput(void *userdata)
{
    enum
    {
        kOutputTurn = 64
    };
    wireguardserver_queue_t *queue   = userdata;
    server_t                *state   = queue->head->state;
    ingress_t               *ingress = queue->head->ingress;
    for (unsigned i = 0; i < kOutputTurn && queue->head != NULL; ++i)
    {
        line_t *line = outputLine(state, ingress);
        if (line == NULL)
        {
            wireguardserverDiscardOutput(queue);
            break;
        }
        /* Keep the binding epoch and reservation in this ingress FIFO
         * until the receiver opens. Recheck authority at that handoff. */
        if (ingress != NULL)
        {
            const bool blocked = tunnelNeighborPayloadBlocked(state->tunnel, line, false);
            if (blocked || tunnelDeliveryPending(line, false))
            {
                const bool waiting = blocked ? tunnelAfterNeighborGateClears(
                                                   state->tunnel, line, false, &queue->writable, flushOutput, queue)
                                             : tunnelAfterPayload(line, false, &queue->writable, flushOutput, queue);
                if (! waiting)
                    wireguardserverDiscardOutput(queue);
                return;
            }
        }
        else if (! tunnelDispatchCanStartBatch(line))
            break;
        wireguardserver_delivery_t *item = takeOutput(queue);
        publish(state, ingress, item->epoch, line, item->packet, true);
        memoryFree(item);
    }
    if (queue->head != NULL && ! wloopDefer(getCurrentWorkerLoop(), &queue->wake, flushOutput, queue))
        wireguardserverDiscardOutput(queue);
}

static void offerOutput(server_t *state, ingress_t *ingress, uint64_t epoch, sbuf_t *packet)
{
    line_t *line = outputLine(state, ingress);
    if (line == NULL)
        goto refuse;
    wireguardserver_queue_t *queue = ingress == NULL ? &state->packet_output : &ingress->output;
    if (queue->head == NULL && tunnelDispatchCanStartBatch(line) &&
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
    if (queue->head == NULL && ! wloopDefer(getCurrentWorkerLoop(), &queue->wake, flushOutput, queue))
    {
        wireguardDispatchRelease(&state->dispatch, charge);
        goto refuse;
    }
    wireguardserver_delivery_t *item = memoryAllocate(sizeof(*item));
    *item                            = (wireguardserver_delivery_t) {
                                   .state = state, .ingress = ingress, .epoch = epoch, .packet = packet, .charge = charge};
    if (queue->tail == NULL)
        queue->head = item;
    else
        queue->tail->next = item;
    queue->tail = item;
    return;
refuse:
    sbufDestroy(packet);
}

static void sendOnIngress(tunnel_t *t, sbuf_t *packet, void *argument)
{
    send_t *send = argument;
    offerOutput(tunnelGetState(t), send->ingress, send->epoch, packet);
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
