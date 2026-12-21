#include "structure.h"

void softiplimiterTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    softiplimiterLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
