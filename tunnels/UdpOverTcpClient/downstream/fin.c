#include "structure.h"

void udpovertcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    udpovertcpFinish(t, l, false);
}
