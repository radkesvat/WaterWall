#include "structure.h"

void bridgeTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    assert(l->is_packet_line);
    bridge_tstate_t *state = tunnelGetState(t);

    tunnelNextUpstreamInit(state->pair_tun, l);
}
