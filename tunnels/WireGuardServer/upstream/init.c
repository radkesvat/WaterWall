#include "WireGuardServer/structure.h"
#include "tunnel_flow_advanced.h"

/* Worker 0 chooses an ingress using the synchronized snapshot. The
 * normal line itself can only be sampled by its ingress worker. */
static void syncIngressPressure(ingress_t *ingress)
{
    tunnel_t  *t       = ingress->owner;
    line_t    *line    = ingress->line;
    const bool open    = tunnelCanSend(t, line, false);
    const bool paused  = ! open || tunnelConsumerPaused(t, line, false);
    mutexLock(&ingress->lock);
    ingress->paused = paused;
    mutexUnlock(&ingress->lock);
    if (open)
    {
        const bool waiting = tunnelNotifyPressure(t, line, false, false);
        discard waiting;
    }
}

void wireguardserverProgress(tunnel_t *t, line_t *line)
{
    server_line_t *slot = lineGetState(line, t);
    if (tunnelNotified(t, line, false, kNotifyPressure))
        syncIngressPressure(slot->ingress);
    if (tunnelNotified(t, line, false, kNotifyGateOpen | kNotifyDelivery))
        wireguardserverFlushOutput(&slot->ingress->output);
}

void wireguardserverTunnelUpstreamInit(tunnel_t *t, line_t *line)
{
    server_t *state = tunnelGetState(t);
    assert(! tunnelchainIsWorkerPacketLine(t->chain, line));
    server_line_t *ls                    = lineGetState(line, t);
    *ls                                  = (server_line_t) {0};
    const address_context_t *source      = lineGetSourceAddressContext(line);
    address_context_t       *destination = lineGetDestinationAddressContext(line);
    /* UDP ingress keeps the remote port separately from its local listener port. */
    const uint16_t peer_port = lineGetRoutingContext(line)->peer_source_port;
    if (UNLIKELY(! atomicLoad(&state->dispatch.open) || ! addresscontextIsIpType(source) || peer_port == 0))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    if (addresscontextSelectTransport(destination, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        tunnelCloseFrom(t, line);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    if (! wireguardserverReserveFreshIngress(state))
    {
        tunnelCloseFrom(t, line);
        return;
    }
    ingress_t *ingress = memoryAllocateZero(sizeof(*ingress));
    if (UNLIKELY(! mutexTryInit(&ingress->lock)))
    {
        memoryFree(ingress);
        mutexLock(&state->bindings_lock);
        --state->unauthenticated_ingress;
        mutexUnlock(&state->bindings_lock);
        tunnelCloseFrom(t, line);
        return;
    }
    atomic_init(&ingress->references, 1);
    atomic_init(&ingress->closing, false);
    atomicAdd(&state->ingress_count, 1);
    ingress->awaiting_proof = true;
    ingress->line           = line;
    ingress->route          = routingcontextSnapshot(lineGetRoutingContext(line));
    ingress->worker         = lineGetWID(line);
    ingress->ip             = source->ip_address;
    ingress->port           = peer_port;
    lineRef(line);
    ls->ingress   = ingress;
    ingress->next = state->ingress_heads[ingress->worker];
    if (ingress->next != NULL)
        ingress->next->previous = ingress;
    state->ingress_heads[ingress->worker] = ingress;
    ingress->owner                        = t;
    syncIngressPressure(ingress);
    tunnelPrevDownstreamEst(t, line);
}
