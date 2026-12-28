#include "structure.h"

void bridgeTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnelPacketPrevDownstreamResume(state->pair_tun, l);
}
