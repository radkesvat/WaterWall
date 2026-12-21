#include "structure.h"

void bridgeTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnel_t              *peer  = state->pair_tun;
    if (l->is_packet_line)
    {
        tunnelPrevDownstreamInit(peer, l);
        return;
    }

    // ReverseClient starts a distinct destination line at this Bridge.
    // User traffic reaches the other Bridge from the listener instead.
    if (peer->next == l->creator)
    {
        if (t->next != NULL)
            tunnelNextUpstreamInit(t, l);
        else
            tunnelCloseFrom(t, l, NULL);
        return;
    }
    if (peer->prev == NULL || lineTunnelIsAttached(l, peer->prev))
    {
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    tunnelSelectUpstreamInit(t, l, peer->prev);
}
