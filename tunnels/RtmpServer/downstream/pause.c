#include "RtmpServer/structure.h"

void rtmpserverTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    rtmpSetApplicationPaused(t, l, true);
}
