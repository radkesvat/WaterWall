#include "RtmpClient/structure.h"

void rtmpclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    rtmpSetApplicationPaused(t, l, false);
}
