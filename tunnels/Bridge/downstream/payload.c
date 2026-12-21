#include "structure.h"

void bridgeTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpstreamPayload(state->pair_tun, l, buf);
        return;
    }
    tunnelPrevDownstreamPayload(t, l, buf);
}
