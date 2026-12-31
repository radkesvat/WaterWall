#include "RtmpServer/interface.h"
#include "rtmp_tunnel.h"

void rtmpserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    /* The shared pump admits the backend after it receives a valid publication. */
    discard rtmpInitLine(t, l);
}
