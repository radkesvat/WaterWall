#include "structure.h"

void bridgeTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpStreamFinish(state->pair_tun, l);
        return;
    }
    tunnelPrevDownStreamFinish(t, l);
}
