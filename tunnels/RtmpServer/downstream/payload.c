#include "RtmpServer/structure.h"

void rtmpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmpSubmitApplication(t, l, buf);
}
