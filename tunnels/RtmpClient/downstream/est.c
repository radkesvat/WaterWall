#include "RtmpClient/structure.h"

void rtmpclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    rtmpNextEstablished(t, l);
}
