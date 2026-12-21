#include "RtmpClient/structure.h"

void rtmpclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    rtmpSetCarrierPaused(t, l, true);
}
