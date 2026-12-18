#include "structure.h"

void speedlimitTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    speedlimitFinish(t, l, true);
}

void speedlimitTunnelUpStreamEst(tunnel_t *t, line_t *l)
{
    speedlimit_lstate_t *state = lineGetState(l, t);
    if (! l->is_packet_line || state->line != NULL)
        tunnelNextUpStreamEst(t, l);
}
