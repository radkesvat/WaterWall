#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    udplistenerRequireCurrentLineWorker(l, "downstream Pause");
    udplistener_lstate_t *ls = lineGetState(l, t);

    ls->read_paused = true;
    udpIngressDrop(&ls->ingress, l);
}
