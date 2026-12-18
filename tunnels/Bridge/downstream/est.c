#include "structure.h"

void bridgeTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpStreamEst(state->pair_tun, l);
        return;
    }
    tunnelPrevDownStreamEst(t, l);
}
