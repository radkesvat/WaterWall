#include "structure.h"

void bridgeTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpstreamEst(state->pair_tun, l);
        return;
    }
    tunnelPrevDownstreamEst(t, l);
}
