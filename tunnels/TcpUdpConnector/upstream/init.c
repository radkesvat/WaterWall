#include "structure.h"
#include "tunnel_startup.h"

void tcpudpconnectorTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    const uint8_t transport = tunnelSelectAndPublishTransport(t, l, kAddressContextTransportBoth);
    if (transport == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }

    const tcpudpconnector_tstate_t *ts = tunnelGetState(t);
    tunnelSelectUpstreamInit(t, l, transport == kAddressContextTransportTcp ? ts->tcp_entry : ts->udp_entry);
}
