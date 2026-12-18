#include "structure.h"

void keepaliveserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
