#include "structure.h"

void tcpudplistenerTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    tcpudplistenerValidateSource(l);
    tunnelPrevDownStreamResume(t, l);
}
