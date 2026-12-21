#include "RtmpServer/structure.h"

void rtmpserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    rtmpNextEstablished(t, l);
}
