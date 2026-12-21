#include "RtmpClient/structure.h"

void rtmpclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    rtmpSetApplicationPaused(t, l, true);
}
