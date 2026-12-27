#include "structure.h"

bool packetsplitstreamTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    packetsplitstream_tstate_t *state = tunnelGetState(t);
    // The download path is the ordinary neighbor. Uploads use the separate entry.
    return topologyConnect(graph, t, state->down_node->instance, NULL) &&
           topologyBranch(graph, t, kTunnelLayerSideNext, state->up_node->instance, &state->up_tunnel);
}
