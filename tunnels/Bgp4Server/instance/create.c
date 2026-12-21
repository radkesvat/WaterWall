#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *bgp4serverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(bgp4server_tstate_t), sizeof(bgp4server_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU    = &bgp4serverTunnelUpstreamInit;
    t->fnFinishU  = &bgp4serverTunnelUpstreamFinish;
    t->fnPayloadU = &bgp4serverTunnelUpstreamPayload;
    t->fnFinishD  = &bgp4serverTunnelDownstreamFinish;
    t->fnPayloadD = &bgp4serverTunnelDownstreamPayload;

    bgp4server_tstate_t *ts = tunnelGetState(t);
    ts->as_number           = (uint16_t) fastRand();
    ts->router_id           = fastRand() * 3U;

    return t;
}
