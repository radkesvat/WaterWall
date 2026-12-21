#include "internal.h"

#include "loggers/network_logger.h"

void vlessclientTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);

    vlessclientOnNextEstablished(t, l, ls);
}
