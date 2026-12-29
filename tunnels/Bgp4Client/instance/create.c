#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *bgp4clientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, sizeof(bgp4client_tstate_t), sizeof(bgp4client_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->required_input_downstream = kBgpFramePrefix;
    t->fnInitU    = &bgp4clientTunnelUpstreamInit;
    t->onLineCleanup = bgpCleanup;
    t->fnPayloadU = &bgp4clientTunnelUpstreamPayload;
    t->fnFinishD  = &bgp4clientTunnelDownstreamFinish;
    t->fnPayloadD = &bgp4clientTunnelDownstreamPayload;

    bgp4client_tstate_t *ts = tunnelGetState(t);
    ts->as_number           = (uint16_t) fastRand();
    ts->router_id           = fastRand() * 3U;

    return t;
}
