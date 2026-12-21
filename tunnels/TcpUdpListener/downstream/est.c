#include "structure.h"

void tcpudplistenerTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownstreamEst(t, l);
}
