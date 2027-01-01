#include "structure.h"

void ptcTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    ptc_tstate_t *state = tunnelGetState(t);

    atomicStoreExplicit(&state->accepting, false, memory_order_release);
}
