#include "structure.h"

void tcpudplistenerTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownstreamPause(t, l);
}
