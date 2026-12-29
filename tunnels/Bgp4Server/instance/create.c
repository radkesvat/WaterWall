#include "structure.h"

tunnel_t *bgp4serverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(bgp4server_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->required_input_upstream = kBgpFramePrefix + kBgpOpenFields;
    t->fnInitU                 = &bgp4serverTunnelUpstreamInit;
    t->onLineCleanup           = bgpCleanup;
    t->fnFinishU               = &bgp4serverTunnelUpstreamFinish;
    t->fnPayloadU              = &bgp4serverTunnelUpstreamPayload;
    t->fnPayloadD              = &bgp4serverTunnelDownstreamPayload;

    return t;
}
