#include "structure.h"

void bridgeTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnelPacketNextUpstreamResume(state->pair_tun, l);
}
