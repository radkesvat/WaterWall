#include "structure.h"

void tcpudplistenerTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownStreamPause(t, l);
}
