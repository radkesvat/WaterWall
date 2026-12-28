#include "structure.h"

void udpovertcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    discard udpovertcpDecode(t, l, tunnelInput(t, l, true), true, true);
}
