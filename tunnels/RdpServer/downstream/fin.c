#include "structure.h"

void rdpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    const rdpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->tunnel == t && ls->is_backend)
    {
        rdpserverBackendFinish(t, l);
        return;
    }
    rdpserverChildFinish(t, l);
}
