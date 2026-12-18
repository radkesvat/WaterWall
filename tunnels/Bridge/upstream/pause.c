#include "structure.h"

void bridgeTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownStreamPause(state->pair_tun, l);
        return;
    }
    tunnelNextUpStreamPause(t, l);
}
