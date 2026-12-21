#include "structure.h"

void preconnectclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpstreamResume(t, l);
    else if (ls->spare != NULL && ls->spare->handing_off)
    {
        ls->spare->read_paused = false;
        preconnectclientAwaitDelivery(ls->spare);
    }
    else if (ls->spare != NULL)
        tunnelNextUpstreamResume(t, ls->spare->carrier);
}
