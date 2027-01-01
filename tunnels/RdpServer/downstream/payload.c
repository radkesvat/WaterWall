#include "structure.h"

/* Only owned lines (the private-service child or the fallback backend) send downstream events to this node. */
void rdpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    const rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel == t && ls->is_backend)
    {
        rdpserverBackendPayload(t, l, buf);
        return;
    }
    rdpserverChildPayload(t, l, buf);
}
