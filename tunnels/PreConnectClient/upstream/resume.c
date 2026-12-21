#include "structure.h"

void preconnectclientTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpStreamResume(t, l);
    else if (ls->spare != NULL && ls->spare->handing_off)
    {
        ls->spare->read_paused = false;
        preconnectclientAwaitDelivery(ls->spare);
    }
    else if (ls->spare != NULL)
        tunnelNextUpStreamResume(t, ls->spare->carrier);
}
