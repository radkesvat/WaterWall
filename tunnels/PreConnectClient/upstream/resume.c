#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    tunnelNextUpStreamResume(t, ls->spare->u);
}
