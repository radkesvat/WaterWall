#include "RtmpServer/structure.h"

void rtmpserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    rtmpSetCarrierPaused(t, l, false);
}
