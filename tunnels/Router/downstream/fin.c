#include "structure.h"

void routerTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    routerCleanup(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
