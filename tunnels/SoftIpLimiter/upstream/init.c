#include "structure.h"
#include "tunnel_startup.h"

void softiplimiterTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    if (tunnelSelectAndPublishTransport(t, l, kAddressContextTransportTcp) == 0)
    {
        tunnelCloseFrom(t, l);
        return;
    }
    softiplimiter_lstate_t *ls = lineGetState(l, t);
    *ls                        = (softiplimiter_lstate_t) {0};
}
