#include "structure.h"

void reverseclientTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    reverseclient_pair_t *pair      = ((reverseclient_lstate_t *) lineGetState(l, t))->pair;
    pair->pending_destination_pause = false;
    if (pair->destination_init_sent)
    {
        tunnelPrevDownStreamResume(t, pair->destination_line);
        return;
    }
    reverseclientTrySendHandshake(pair);
}
