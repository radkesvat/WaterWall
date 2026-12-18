#include "structure.h"

void bridgeTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownStreamResume(state->pair_tun, l);
        return;
    }
    tunnelNextUpStreamResume(t, l);
}
