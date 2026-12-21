#include "structure.h"

void preconnectclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpstreamPause(t, l);
    else if (ls->spare != NULL && ls->spare->handing_off)
        ls->spare->read_paused = true;
    else if (ls->spare != NULL)
        tunnelNextUpstreamPause(t, ls->spare->carrier);
}
