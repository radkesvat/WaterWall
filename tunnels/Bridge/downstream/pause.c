#include "structure.h"

void bridgeTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpStreamPause(state->pair_tun, l);
        return;
    }
    tunnelPrevDownStreamPause(t, l);
}
