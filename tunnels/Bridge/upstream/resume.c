#include "structure.h"

void bridgeTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownstreamResume(state->pair_tun, l);
        return;
    }
    tunnelNextUpstreamResume(t, l);
}
