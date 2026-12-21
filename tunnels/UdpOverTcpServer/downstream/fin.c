#include "structure.h"

void udpovertcpserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
