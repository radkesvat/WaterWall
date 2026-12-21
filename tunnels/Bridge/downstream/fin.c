#include "structure.h"

void bridgeTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpstreamFinish(state->pair_tun, l);
        return;
    }
    tunnelPrevDownstreamFinish(t, l);
}
