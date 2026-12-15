#include "structure.h"

void rdpserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    rdpserver_lstate_t *cls = lineGetState(l, t);
    if (cls->tunnel != t || cls->front == NULL)
        return;
    if (cls->is_backend)
    {
        rdpserverBackendPause(t, l, true);
        return;
    }
    if (! cls->is_child)
        return;
    line_t *front = cls->front;
    if (rdpserverStillMine(t, front))
        tunnelPrevDownStreamPause(t, front);
}
