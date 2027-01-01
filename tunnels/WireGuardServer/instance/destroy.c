#include "WireGuardServer/structure.h"

void wireguardserverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard   context;
    server_t *state = tunnelGetState(t);
    assert(atomicLoad(&state->dispatch.count) == 0 && atomicLoad(&state->ingress_count) == 0);
    nodeDestroyChild(&state->ptc_node);
    nodeDestroyChild(&state->binding_node);
    nodeDestroyChild(&state->controller_node);
    while (state->binding_head != NULL)
        wireguardserverClearBinding(state, state->binding_head);
    binding_map_t_drop(&state->epochs);
    wireguardPrefixDestroy(&state->ranges);
    memoryFree(state->ingress_heads);
    wireguardDeviceDestroy(&state->engine);
    mutexDestroy(&state->bindings_lock);
    tunnelDestroy(t);
}
