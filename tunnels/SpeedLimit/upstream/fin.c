#include "structure.h"

void speedlimitTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    speedlimitFinish(t, l, true);
}

void speedlimitTunnelUpstreamEst(tunnel_t *t, line_t *l)
{
    speedlimit_lstate_t *state = lineGetState(l, t);
    if (! l->is_packet_line || state->line != NULL)
        tunnelNextUpstreamEst(t, l);
}
