#include "structure.h"

void bridgeTunnelUpStreamEst(tunnel_t *t, line_t *l)
{
    assert(l->is_packet_line);
    bridge_tstate_t *state = tunnelGetState(t);

    tunnelPrevDownStreamEst(state->pair_tun, l);
}
