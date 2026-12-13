#include "structure.h"

void reverseclientTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(l, t))->pair;
    if (! pair->destination_init_sent)
    {
        pair->pending_destination_pause = true;
        return;
    }
    pair->pending_destination_pause = false;
    tunnelPrevDownStreamPause(t, pair->destination_line);
}
