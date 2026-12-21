#include "structure.h"

void udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
