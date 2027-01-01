#include "structure.h"

#include "loggers/network_logger.h"

void rdpserverTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    address_context_t *destination = lineGetDestinationAddressContext(l);
    const uint8_t      transport   = addresscontextSelectTransport(destination, kAddressContextTransportTcp);
    if (transport == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportTcp);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    addresscontextSetOnlyProtocol(destination, IP_PROTO_TCP);

    /* The protected next chain is NOT initialized here; only after a valid proof. */
    if (! rdpserverLinestateStart(t, l, lineGetState(l, t)))
    {
        tunnelPrevDownStreamFinish(t, l);
        return;
    }
    const rdpserver_tstate_t *ts = tunnelGetState(t);
    if (ts->has_fallback)
    {
        /* Eager backend: the owned backend child exists from frontend Init. */
        lineRef(l);
        if (! rdpserverBackendCreate(t, l) && rdpserverStillMine(t, l))
        {
            LOGW("RdpServer: could not create the fallback backend; closing");
            rdpserverCloseFatal(t, l);
        }
        lineUnref(l);
    }
}
