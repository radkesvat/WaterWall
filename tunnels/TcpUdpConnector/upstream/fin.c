#include "structure.h"

void tcpudpconnectorTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    tcpudpconnector_lstate_t *ls        = lineGetState(l, t);
    tunnel_t                 *connector = tcpudpconnectorGetSelectedUpstreamTunnel(t, l);

    tcpudpconnectorLinestateDestroy(ls);
    tunnelUpstreamFinish(connector, l);
}
