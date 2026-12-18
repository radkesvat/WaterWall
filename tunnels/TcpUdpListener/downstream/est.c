#include "structure.h"

void tcpudplistenerTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownStreamEst(t, l);
}
