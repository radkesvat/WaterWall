#include "structure.h"

#include "loggers/network_logger.h"

void halfduplexserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    if (addresscontextSelectTransport(destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelCloseFrom(t, l, NULL);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    halfduplexserverLinestateInitialize(ls);
    ls->ingress_tunnel = t;

    tunnelPrevDownstreamEst(t, l);
}
