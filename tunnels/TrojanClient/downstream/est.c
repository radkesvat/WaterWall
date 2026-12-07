#include "internal.h"

#include "loggers/network_logger.h"

void trojanclientTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);

    trojanclientOnNextEstablished(t, l, ls);
}
