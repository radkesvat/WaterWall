#include "structure.h"

void ptcTunnelOnStart(tunnel_t *t)
{
    ptc_tstate_t *state = tunnelGetState(t);
    assert(state->routes_v4 == NULL && state->owned_lines == NULL);

    state->route_worker_count = getWorkersCount();
    state->routes_v4          = memoryAllocateZero(sizeof(*state->routes_v4) * (size_t) state->route_worker_count);
    state->owned_worker_count = state->route_worker_count;
    state->owned_lines        = memoryAllocateZero(sizeof(*state->owned_lines) * (size_t) state->owned_worker_count);
    atomicStoreExplicit(&state->accepting, true, memory_order_release);
}
