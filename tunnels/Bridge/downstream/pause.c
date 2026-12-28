#include "structure.h"

void bridgeTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnelPacketNextUpstreamPause(state->pair_tun, l);
}
