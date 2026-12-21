#include "structure.h"

void bridgeTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownstreamPause(state->pair_tun, l);
        return;
    }
    tunnelNextUpstreamPause(t, l);
}
