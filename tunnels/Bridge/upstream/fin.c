#include "structure.h"

void bridgeTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownStreamFinish(state->pair_tun, l);
        return;
    }
    tunnelNextUpStreamFinish(t, l);
}
