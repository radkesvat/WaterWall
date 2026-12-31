#include "structure.h"

#include "loggers/network_logger.h"
#include "tunnel_startup.h"

void authenticationserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    authenticationserver_tstate_t *ts = tunnelGetState(t);
    authenticationserver_lstate_t *ls = lineGetState(l, t);

    authenticationserverLinestateInitialize(ls, lineGetBufferPool(l));
    if (ts->verbose)
    {
        LOGD("AuthenticationServer: upstream Init; line state initialized and downstream Est will be sent");
    }
    tunnelPrevDownstreamEst(t, l);
}
