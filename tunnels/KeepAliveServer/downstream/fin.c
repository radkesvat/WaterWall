#include "structure.h"

void keepaliveserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
