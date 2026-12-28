#include "WireGuardServer/structure.h"

static uint64_t destinationBindingEpoch(server_t *state, const sbuf_t *packet)
{
    ip4_hdr_t header;
    if (sbufGetLength(packet) < sizeof(header))
        return 0;
    sbufRead(packet, &header, sizeof(header));
    if (IPH_V(&header) != 4)
        return 0;

    ip_addr_t destination;
    ipAddrCopyFromIp4(destination, header.dest);
    return wireguardserverSourceEpoch(state, &destination);
}

static void sendInner(tunnel_t *t, sbuf_t *packet, void *argument)
{
    const uint64_t epoch = argument != NULL ? *(const uint64_t *) argument : 0;
    server_t      *state = tunnelGetState(t);
    if (state->releasing_since == NULL)
        wireguardserverReconcile(state, false);
    /* The destination may have been reassigned since this packet was queued. */
    if (state->connection && UNLIKELY(epoch == 0 || destinationBindingEpoch(state, packet) != epoch))
        goto refuse;
    /* Reconciliation and authorization can take time after a packet leaves its slot. */
    if (state->releasing_since != NULL && wireguardExpired(*state->releasing_since, REKEY_ATTEMPT_TIME))
        goto refuse;
    wireguard_peer_t *peer = wireguardCommonRouteInner(&state->engine, packet);
    if (UNLIKELY(peer == NULL))
        goto refuse;
    /* A response during Pause can make the key usable while the slot stays
     * occupied. Service that peer first when fresh traffic beats the tick. */
    if (state->releasing_since == NULL && state->has_pending &&
        wireguardserverServicePendingBinding(state, peer->context))
        goto refuse;
    wireguardCommonSendRouted(&state->engine, packet, peer);
    return;
refuse:
    sbufDestroy(packet);
}

void wireguardserverSendHeldInner(server_t *state, sbuf_t *packet, uint64_t epoch, uint32_t since)
{
    /* All other inner deliveries are force-queued. Only this packet can lose its key and return to the pending slot
     * here. */
    assert(state->releasing_since == NULL);
    state->releasing_since = &since;
    sendInner(state->tunnel, packet, &epoch);
    state->releasing_since = NULL;
}

static void freeArgument(void *argument)
{
    memoryFree(argument);
}

input_result_t wireguardserverTunnelDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t   *packet = inputTake(input);
    server_t *state = tunnelGetState(t);
    assert(tunnelchainIsWorkerPacketLine(t->chain, line));
    discard   line;
    uint64_t *epoch = NULL;
    if (state->connection)
    {
        epoch  = memoryAllocate(sizeof(*epoch));
        *epoch = destinationBindingEpoch(state, packet);
    }
    wireguardDispatch(&state->dispatch, 0, t, packet, epoch, sendInner, epoch != NULL ? freeArgument : NULL);
    return kInputReady;
}
