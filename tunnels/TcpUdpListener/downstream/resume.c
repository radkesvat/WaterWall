#include "structure.h"

void tcpudplistenerTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownstreamResume(t, l);
}
