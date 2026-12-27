#include "structure.h"

void preconnectclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls    = lineGetState(l, t);
    preconnectclient_spare_t  *spare = ls->spare;
    if (spare != NULL && spare->handing_off && lineCanStartWork(spare->application, t))
    {
        // The surviving application can resume a paused server-first
        // prefix. The carrier owns this handoff until it has settled.
        tunnelDeferFinish(t, l);
        preconnectclientAwaitDelivery(spare);
    }
}
