#include "structure.h"

void bridgeTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownstreamFinish(state->pair_tun, l);
        return;
    }
    tunnelNextUpstreamFinish(t, l);
}
