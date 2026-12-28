#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *udpovertcpclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(udpovertcpclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU       = &udpovertcpclientTunnelUpstreamInit;
    t->onLineCleanup = udpovertcpclientCleanup;
    t->fnPayloadU    = &udpovertcpclientTunnelUpstreamPayload;
    t->fnFinishD     = &udpovertcpclientTunnelDownstreamFinish;
    t->fnPayloadD    = &udpovertcpclientTunnelDownstreamPayload;

    t->required_input_downstream = kUotFrameLimit;
    // A yielded batch can still have complete datagrams when Finish arrives.
    t->onProtocolProgress = udpovertcpclientTunnelDownstreamFinish;

    return t;
}
