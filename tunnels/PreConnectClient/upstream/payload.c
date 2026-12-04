#include "structure.h"

#include "loggers/network_logger.h"

void preconnectclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    tunnelNextUpStreamPayload(t, ls->spare->u, buf);
}
