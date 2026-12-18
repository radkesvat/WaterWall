#include "structure.h"

void bridgeTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    if (l->is_packet_line)
    {
        const bridge_tstate_t *state = tunnelGetState(t);
        tunnelPrevDownStreamPayload(state->pair_tun, l, buf);
        return;
    }
    tunnelNextUpStreamPayload(t, l, buf);
}
