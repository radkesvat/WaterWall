#include "structure.h"

void tcpudplistenerTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownStreamFinish(t, l);
}
