#include "structure.h"

void speedlimitTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    speedlimitFinish(t, l, false);
}

void speedlimitTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    speedlimit_lstate_t *state = lineGetState(l, t);
    if (! l->is_packet_line || state->line != NULL)
        tunnelPrevDownstreamEst(t, l);
}
