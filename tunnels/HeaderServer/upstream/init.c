#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    headerserver_tstate_t *ts = tunnelGetState(t);
    headerserver_lstate_t *ls = lineGetState(l, t);

    if (ts->override_mode != kHeaderServerOverrideModeConstant)
    {
        address_context_t *dest      = lineGetDestinationAddressContext(l);
        const uint8_t      transport = lineSelectInputTransport(t, l, kAddressContextTransportTcp);
        if (transport == 0)
        {
            tunnelLogTransportRefusal(t, dest, kAddressContextTransportTcp);
            tunnelCloseFrom(t, l);
            return;
        }
        addresscontextSetTransportOffer(dest, transport);
    }

    *ls = (headerserver_lstate_t) {0};

    if (ts->override_mode == kHeaderServerOverrideModeConstant)
    {
        addresscontextSetPort(lineGetDestinationAddressContext(l), ts->constant_port);
        headerserverOpen(t, l, NULL);
    }
}
