#include "RtmpServer/structure.h"

void rtmpserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    rtmpSetApplicationPaused(t, l, false);
}
