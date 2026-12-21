#include "RtmpClient/structure.h"

void rtmpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    rtmpApplicationFinish(t, l, kRtmpCloseFromPrev);
}
