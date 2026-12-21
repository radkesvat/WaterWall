#include "structure.h"

void realityclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    realityclientLinestateDestroy(lineGetState(l, t));
    tunnelNextUpstreamFinish(t, l);
}
