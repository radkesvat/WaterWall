#include "structure.h"

void bridgeTunnelDownStreamInit(tunnel_t *t, line_t *l)
{
    assert(l->is_packet_line);
    bridge_tstate_t *state = tunnelGetState(t);

    tunnelNextUpStreamInit(state->pair_tun, l);
}
