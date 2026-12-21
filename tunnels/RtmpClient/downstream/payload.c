#include "RtmpClient/structure.h"

void rtmpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmpSubmitCarrier(t, l, buf);
}
