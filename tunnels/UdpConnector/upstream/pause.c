#include "structure.h"

#include "loggers/network_logger.h"

void udpconnectorTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    udpconnector_lstate_t *ls = lineGetState(l, t);

    if (! ls->socket_lost)
    {
        ls->read_paused = true;
        udpIngressDrop(&ls->ingress, l);
    }
}
