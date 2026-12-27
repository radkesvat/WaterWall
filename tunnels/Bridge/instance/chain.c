#include "structure.h"

bool bridgeTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    bridge_tstate_t *state = tunnelGetState(t);
    tunnel_t        *peer  = state->pair_node->instance;
    assert(peer != NULL);
    state->pair_tun = peer;

    // A pair shares both layer constraints and line storage without a next link between the peers.
    return topologyRelate(graph, t, kTunnelLayerSidePrev, peer, kTunnelLayerSidePrev, kTunnelLayerRelationSame) &&
           topologyRelate(graph, t, kTunnelLayerSideNext, peer, kTunnelLayerSideNext, kTunnelLayerRelationSame);
}
