#include "internal.h"

void httpproxyserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    hpsFinish(lineGetState(l, t), kHpsUpstream);
}
