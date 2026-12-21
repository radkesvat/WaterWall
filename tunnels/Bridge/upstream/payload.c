#include "structure.h"

void bridgeTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownstreamPayload(state->pair_tun, l, buf);
        return;
    }
    tunnelNextUpstreamPayload(t, l, buf);
}
