#include "structure.h"

void preconnectserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    preconnectserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
