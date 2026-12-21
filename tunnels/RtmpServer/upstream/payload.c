#include "RtmpServer/structure.h"

void rtmpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    rtmpSubmitCarrier(t, l, buf);
}
