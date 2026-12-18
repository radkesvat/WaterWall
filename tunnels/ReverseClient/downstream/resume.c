#include "structure.h"

void reverseclientTunnelDownStreamResume(tunnel_t *t, line_t *line)
{
    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(line, t))->pair;
    if (pair->closing)
        return;
    if (line == pair->destination_line)
    {
        reverseclient_activation_t *activation = &pair->activation;
        if (activation->dispatching && (activation->source_held || activation->destination_paused))
        {
            activation->destination_paused = false;
            activation->source_held        = true;
            reverseclientScheduleWake(pair);
            return;
        }
        activation->destination_paused = false;
        if (pair->transport_line != NULL)
            tunnelNextUpStreamResume(t, pair->transport_line);
        return;
    }
    pair->pending_destination_pause = false;
    if (pair->destination_init_sent)
    {
        pair->destination_read_paused = false;
        tunnelNextUpStreamResume(t, pair->destination_line);
        return;
    }
    reverseclientTrySendHandshake(pair);
}
