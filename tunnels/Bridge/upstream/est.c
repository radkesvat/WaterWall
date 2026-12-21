#include "structure.h"

void bridgeTunnelUpstreamEst(tunnel_t *t, line_t *l)
{
    assert(l->is_packet_line);
    bridge_tstate_t *state = tunnelGetState(t);

    tunnelPrevDownstreamEst(state->pair_tun, l);
}
