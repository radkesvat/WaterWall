#include "structure.h"

void softiplimiterTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    softiplimiterLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
