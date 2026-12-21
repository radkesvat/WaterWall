#include "structure.h"

void tcpudpconnectorTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    tunnel_t *connector = tcpudpconnectorGetSelectedUpstreamTunnel(t, l);
    tunnelUpstreamResume(connector, l);
}
