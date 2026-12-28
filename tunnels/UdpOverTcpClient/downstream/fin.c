#include "structure.h"

void udpovertcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    discard udpovertcpDecode(t, l, tunnelInput(t, l, false), false, true);
}
