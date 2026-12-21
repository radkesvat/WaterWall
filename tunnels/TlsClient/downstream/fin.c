#include "structure.h"

void tlsclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tlsclientLinestateDestroy(lineGetState(l, t));
    tunnelPrevDownstreamFinish(t, l);
}
