#include "routed_payload.h"
#include "structure.h"

static bool canTransmit(void *context, wireguard_peer_t *peer)
{
    discard peer;
    return wireguardclientReadyForData(context);
}

static bool sendToCarrier(void *context, sbuf_t *packet, wireguard_peer_t *selected_peer, const ip_addr_t *ip,
                          uint16_t port)
{
    discard selected_peer;
    discard ip;
    discard port;

    wireguardclient_tstate_t *state = context;
    if (! wireguardclientCarrierWritable(state))
    {
        reuseBuffer(packet);
        return false;
    }
    tunnelNextUpStreamPayload(state->tunnel, state->carrier, packet);
    return true;
}

static void deliverInner(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    discard peer;

    wireguardclient_tstate_t *state = context;
    line_t                   *line  = tunnelchainGetWorkerPacketLine(state->tunnel->chain, 0);
    lineDeliverPayloadSnapshot(line, tunnelPrevDownStreamPayload, state->tunnel, packet, NULL);
}

static void keyUnavailable(void *context, sbuf_t *packet, wireguard_peer_t *peer)
{
    discard peer;

    wireguardclient_tstate_t *state = context;
    assert(state->key_refused_packet == NULL);
    state->key_refused_packet = packet;
}

sbuf_t *wireguardclientTrySendInner(wireguardclient_tstate_t *state, sbuf_t *packet)
{
    /* A refusal returns the plaintext synchronously without carrier output.
     * Fresh inner packets always enter through the worker queue. */
    assert(state->key_refused_packet == NULL);
    wireguardCommonSendInner(&state->engine, packet);
    sbuf_t *refused           = state->key_refused_packet;
    state->key_refused_packet = NULL;
    return refused;
}

const wireguard_callbacks_t wireguardclientEngineCallbacks = {
    .output          = sendToCarrier,
    .can_transmit    = canTransmit,
    .inner           = deliverInner,
    .key_unavailable = keyUnavailable,
};
