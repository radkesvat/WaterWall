#include "structure.h"

void quicserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    quicFinishCarrier(t, l);
}
