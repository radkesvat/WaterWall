#include "structure.h"

void headerclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    headerclientLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
