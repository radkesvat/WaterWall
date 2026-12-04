#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    preconnectclientCloseSpare(ls->spare, kPreConnectClientCloseFromPrev);
}
