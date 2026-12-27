#include "structure.h"

void tcpudplistenerTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    tcpudplistenerValidateSource(l);
}
