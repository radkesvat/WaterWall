#include "RtmpClient/structure.h"

void rtmpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    rtmpCarrierFinish(t, l, kRtmpCloseFromNext);
}
