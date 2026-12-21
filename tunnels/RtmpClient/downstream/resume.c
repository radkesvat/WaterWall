#include "RtmpClient/structure.h"

void rtmpclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    rtmpSetCarrierPaused(t, l, false);
}
