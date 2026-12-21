#include "structure.h"

void tcpudpconnectorTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tcpudpconnector_lstate_t *ls = lineGetState(l, t);

    tcpudpconnectorLinestateDestroy(ls);
    tunnelPrevDownstreamFinish(t, l);
}
