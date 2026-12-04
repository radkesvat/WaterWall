#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    preconnectclientCloseSpare(ls->spare, kPreConnectClientCloseFromNext);
}
