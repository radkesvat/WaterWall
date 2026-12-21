#include "structure.h"

void tcpudpconnectorTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    tunnel_t *connector = tcpudpconnectorGetSelectedUpstreamTunnel(t, l);
    tunnelUpstreamPause(connector, l);
}
