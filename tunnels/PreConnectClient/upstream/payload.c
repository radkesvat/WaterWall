#include "structure.h"

void preconnectclientTunnelUpStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->direct)
        tunnelNextUpStreamPayload(t, l, buf);
    else if (ls->spare != NULL)
        tunnelNextUpStreamPayload(t, ls->spare->carrier, buf);
    else
        lineReuseBuffer(l, buf);
}
