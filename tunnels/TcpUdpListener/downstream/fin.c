#include "structure.h"

void tcpudplistenerTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownstreamFinish(t, l);
}
