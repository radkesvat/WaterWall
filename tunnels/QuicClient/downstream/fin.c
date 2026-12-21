#include "structure.h"

void quicclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    quicFinishCarrier(t, l);
}
