#include "structure.h"

bool packetduplicatorTunnelDescribe(tunnel_t *t, topology_t *graph)
{
    packetduplicator_tstate_t *state = tunnelGetState(t);
    // Resolve every entry, including private helpers in front of the ordinary next hop.
    packetduplicator_branch_t *first = &state->branches[0];
    if (! topologyConnect(graph, t, first->node->instance, &first->entry))
        return false;
    for (size_t i = 1; i < state->count; ++i)
    {
        packetduplicator_branch_t *branch = &state->branches[i];
        if (! topologyBranch(graph, t, kTunnelLayerSideNext, branch->node->instance, &branch->entry))
            return false;
    }
    return true;
}
