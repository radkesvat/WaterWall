#include "RtmpServer/structure.h"

void rtmpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    rtmpCarrierFinish(t, l, kRtmpCloseFromPrev);
}
