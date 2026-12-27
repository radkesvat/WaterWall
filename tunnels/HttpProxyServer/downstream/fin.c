#include "internal.h"

void httpproxyserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    hpsFinish(lineGetState(l, t), kHpsDownstream);
}
