#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *udpovertcpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(udpovertcpclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &udpovertcpclientTunnelUpstreamInit;
    t->fnFinishU  = &udpovertcpclientTunnelUpstreamFinish;
    t->fnPayloadU = &udpovertcpclientTunnelUpstreamPayload;
    t->fnFinishD  = &udpovertcpclientTunnelDownstreamFinish;
    t->fnPayloadD = &udpovertcpclientTunnelDownstreamPayload;

    return t;
}
