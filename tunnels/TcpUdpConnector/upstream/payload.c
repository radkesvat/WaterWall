#include "structure.h"

void tcpudpconnectorTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnel_t *connector = tcpudpconnectorGetSelectedUpstreamTunnel(t, l);
    tunnelUpstreamPayload(connector, l, buf);
}
