#include "structure.h"

void preconnectclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->spare != NULL)
        preconnectclientCloseSpare(ls->spare, kPreConnectClientCloseFromNext);
    else
        preconnectclientLinestateDestroy(t, l);
}
