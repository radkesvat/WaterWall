#include "structure.h"

void preconnectclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->spare != NULL)
        preconnectclientCloseSpare(ls->spare, kPreConnectClientCloseFromPrev);
    else
        preconnectclientLinestateDestroy(t, l);
}
