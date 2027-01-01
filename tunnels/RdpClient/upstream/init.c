#include "structure.h"

#include "loggers/network_logger.h"

void rdpclientTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *dest      = lineGetDestinationAddressContext(l);
    const uint8_t      transport = addresscontextSelectTransport(dest, kAddressContextTransportTcp);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, dest, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    addresscontextSetTransportOffer(dest, transport);

    if (! rdpclientLinestateStart(t, l))
    {
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    rdpclient_lstate_t *ls      = lineGetState(l, t);
    line_t             *carrier = ls->carrier;
    /* The carrier toward next inherits the selected transport offer. */
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(carrier), transport);
    lineRef(l);
    if (! lineCallWithRef(carrier, tunnelNextUpStreamInit, t) || ! rdpclientStillMine(t, l))
    {
        lineUnref(l);
        return;
    }
    rdpclientSendConnectionRequest(t, l);
    lineUnref(l);
}
