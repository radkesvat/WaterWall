#include "structure.h"

void bridgeTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    const bridge_tstate_t *state = tunnelGetState(t);
    tunnel_t              *peer  = state->pair_tun;
    if (l->is_packet_line)
    {
        tunnelPrevDownStreamInit(peer, l);
        return;
    }

    // ReverseClient starts a distinct destination line at this Bridge.
    // User traffic reaches the other Bridge from the listener instead.
    if (peer->next == l->dispatch_owner)
    {
        if (t->next != NULL)
            tunnelNextUpStreamInit(t, l);
        else
            tunnelCloseFrom(t, l, NULL);
        return;
    }
    if (peer->prev == NULL || lineTunnelIsAttached(l, peer->prev))
    {
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    tunnelSelectUpStreamInit(t, l, peer->prev);
}
