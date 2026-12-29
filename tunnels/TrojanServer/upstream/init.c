#include "internal.h"
#include "tunnel_startup.h"

void trojanserverTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    trojanserverLinestateInitialize(ls, t, l, kTrojanServerLineKindClient);
}
