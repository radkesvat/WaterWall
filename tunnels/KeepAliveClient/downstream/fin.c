#include "structure.h"

void keepaliveclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclientLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
