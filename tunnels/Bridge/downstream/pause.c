#include "structure.h"

void bridgeTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpstreamPause(state->pair_tun, l);
        return;
    }
    tunnelPrevDownstreamPause(t, l);
}
