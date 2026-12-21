#include "RtmpServer/structure.h"

void rtmpserverTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    rtmpSetCarrierPaused(t, l, true);
}
