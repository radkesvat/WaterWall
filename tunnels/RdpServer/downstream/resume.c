#include "structure.h"

void rdpserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    rdpserver_lstate_t *cls = lineGetState(l, t);
    if (cls->tunnel != t || cls->front == NULL)
        return;
    if (cls->is_backend)
    {
        rdpserverBackendPause(t, l, false);
        return;
    }
    if (! cls->is_child)
        return;
    line_t *front = cls->front;
    if (rdpserverStillMine(t, front))
        tunnelPrevDownStreamResume(t, front);
}
