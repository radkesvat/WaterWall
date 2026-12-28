#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *udpovertcpserverTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node, 0, sizeof(udpovertcpserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->fnInitU       = &udpovertcpserverTunnelUpstreamInit;
    t->onLineCleanup = udpovertcpserverCleanup;
    t->fnFinishU     = &udpovertcpserverTunnelUpstreamFinish;
    t->fnPayloadU    = &udpovertcpserverTunnelUpstreamPayload;
    t->fnPayloadD    = &udpovertcpserverTunnelDownstreamPayload;

    t->required_input_upstream = kUotFrameLimit;
    // A yielded batch can still have complete datagrams when Finish arrives.
    t->onProtocolProgress = udpovertcpserverTunnelUpstreamFinish;

    return t;
}
