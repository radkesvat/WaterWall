#include "EnetServer/structure.h"

void enetserverTunnelUpStreamInit(tunnel_t *t, line_t *carrier)
{
    /* The UDP source owns this carrier. Its service line is created only after the ENet handshake. */
    if (! enetEndpointPrepareInit(t, carrier) || ! enetEndpointAttachServer(t, carrier))
    {
        tunnelCloseFrom(t, carrier, NULL);
        return;
    }
    enetEndpointStartServer(t, carrier);
}
