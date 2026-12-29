#include "structure.h"

void bridgeTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnelPacketPrevDownstreamPause(state->pair_tun, l);
}
