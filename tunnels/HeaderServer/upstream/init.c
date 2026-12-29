#include "structure.h"
#include "tunnel_startup.h"

void headerserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    const headerserver_tstate_t *ts = tunnelGetConstState(t);
    if (ts->override_mode == kHeaderServerOverrideModeConstant)
    {
        addresscontextSetPort(lineGetDestinationAddressContext(l), ts->constant_port);
        tunnelNextUpstreamInit(t, l);
        tunnelMakeTransparent(t, l);
        return;
    }

    if (ts->override_mode == kHeaderServerOverrideModeProxyProtocolSourceFields)
        *(headerserver_lstate_t *) lineGetState(l, t) = (headerserver_lstate_t) {0};
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
        tunnelCloseFrom(t, l);
}
