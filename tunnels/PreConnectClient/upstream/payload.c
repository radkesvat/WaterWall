#include "structure.h"

void preconnectclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpstreamPayload(t, l, buf);
    else if (ls->spare != NULL)
        tunnelNextUpstreamPayload(t, ls->spare->carrier, buf);
    else
        lineReuseBuffer(l, buf);
}
