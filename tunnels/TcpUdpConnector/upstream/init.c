#include "structure.h"

void tcpudpconnectorTunnelUpStreamInit(tunnel_t *t, line_t *l)
{
    tunnel_t *entry = tcpudpconnectorSelectUpStreamTunnel(t, l);
    if (entry == NULL)
    {
        tunnelLogTransportRefusal(t, lineGetDestinationAddressContext(l), kAddressContextTransportBoth);
        tunnelCloseFrom(t, l, NULL);
        return;
    }

    tcpudpconnectorLinestateInitialize(lineGetState(l, t), entry);
    tunnelSelectUpStreamInit(t, l, entry);
}
