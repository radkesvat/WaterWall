#pragma once

#include "wwapi.h"

typedef struct bridge_tstate_s
{
    node_t   *pair_node;
    tunnel_t *pair_tun;
} bridge_tstate_t;

// Resolve only after topology assembly and private helper placement. An
// intervening node cannot participate in these selected normal-line edges.
static inline tunnel_t *bridgeGetPeer(tunnel_t *bridge)
{
    if (bridge == NULL || bridge->node == NULL || bridge->node->type == NULL ||
        stringCompare(bridge->node->type, "Bridge") != 0)
        return NULL;
    const bridge_tstate_t *state = tunnelGetState(bridge);
    return state->pair_tun;
}

static inline tunnel_t *bridgeDestinationEntry(tunnel_t *owner)
{
    tunnel_t *peer = bridgeGetPeer(owner->prev);
    return peer != NULL && owner->prev->next == owner && peer->next != NULL ? peer : NULL;
}
