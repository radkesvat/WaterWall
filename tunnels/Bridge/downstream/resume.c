#include "structure.h"

void bridgeTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpStreamResume(state->pair_tun, l);
        return;
    }
    tunnelPrevDownStreamResume(t, l);
}
