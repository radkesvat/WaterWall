#include "structure.h"

void ptcTunnelOnQuiesceRequest(tunnel_t *t)
{
    ptc_tstate_t *state = tunnelGetState(t);

    atomicStoreExplicit(&state->accepting, false, memory_order_release);
}
