#include "structure.h"

void bridgeTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpstreamResume(state->pair_tun, l);
        return;
    }
    tunnelPrevDownstreamResume(t, l);
}
