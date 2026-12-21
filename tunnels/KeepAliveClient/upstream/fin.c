#include "structure.h"

void keepaliveclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclientLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
