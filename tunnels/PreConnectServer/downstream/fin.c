#include "structure.h"

void preconnectserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
