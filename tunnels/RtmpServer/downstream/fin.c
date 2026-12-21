#include "RtmpServer/structure.h"

void rtmpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    rtmpApplicationFinish(t, l, kRtmpCloseFromNext);
}
