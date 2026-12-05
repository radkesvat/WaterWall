#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    tunnelNextUpStreamPause(t, ls->spare->u);
}
