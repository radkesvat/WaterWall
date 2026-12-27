#include "structure.h"

#include "loggers/network_logger.h"

bool ipmanipulatorDescribe(tunnel_t *t, topology_t *graph)
{
    ipmanipulator_tstate_t *state = tunnelGetState(t);
    const tunnel_t         *next  = topologyNext(graph, t);
    const node_t           *sni   = state->trick_real_sni_upstream_node;
    const node_t           *fin   = state->trick_real_fin_upstream_node;

    if (sni != NULL && sni->instance == next)
    {
        LOGF("IpManipulator: real-sni-upstream-node must differ from the normal next node");
        return false;
    }
    if (fin != NULL && fin->instance == next)
    {
        LOGF("IpManipulator: real-fin-upstream-node must differ from the normal next node");
        return false;
    }

    // Both names may refer to the same branch. The builder resolves both entries.
    return (sni == NULL ||
            topologyBranch(graph, t, kTunnelLayerSideNext, sni->instance, &state->trick_real_sni_upstream_tunnel)) &&
           (fin == NULL ||
            topologyBranch(graph, t, kTunnelLayerSideNext, fin->instance, &state->trick_real_fin_upstream_tunnel));
}
