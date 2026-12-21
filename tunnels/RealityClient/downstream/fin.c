#include "structure.h"

void realityclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    realityclientLinestateDestroy(lineGetState(l, t));
    tunnelPrevDownstreamFinish(t, l);
}
