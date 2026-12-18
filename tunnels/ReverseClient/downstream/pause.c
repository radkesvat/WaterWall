#include "structure.h"

void reverseclientTunnelDownStreamPause(tunnel_t *t, line_t *line)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    if (pair->closing)
        return;
    if (line == pair->destination_line)
    {
        pair->activation.destination_paused = true;
        if (pair->transport_line != NULL)
            tunnelNextUpStreamPause(t, pair->transport_line);
        return;
    }
    if (! pair->destination_init_sent)
    {
        pair->pending_destination_pause = true;
        return;
    }
    pair->pending_destination_pause = false;
    pair->destination_read_paused   = true;
    tunnelNextUpStreamPause(t, pair->destination_line);
}
