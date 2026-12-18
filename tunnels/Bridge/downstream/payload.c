#include "structure.h"

void bridgeTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelNextUpStreamPayload(state->pair_tun, l, buf);
        return;
    }
    tunnelPrevDownStreamPayload(t, l, buf);
}
