#include "structure.h"

void udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpFinish(t, l, true);
}
