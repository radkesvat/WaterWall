#include "structure.h"

void tcpudplistenerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                  context;
    tcpudplistener_tstate_t *ts = tunnelGetState(t);
    nodeDestroyChild(&ts->tcp_node);
    nodeDestroyChild(&ts->udp_node);
    tunnelDestroy(t);
}
