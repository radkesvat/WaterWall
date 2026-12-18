#include "structure.h"

void preconnectclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpStreamPause(t, l);
    else if (ls->spare != NULL)
        tunnelNextUpStreamPause(t, ls->spare->carrier);
}
