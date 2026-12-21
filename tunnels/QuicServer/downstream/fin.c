#include "structure.h"

void quicserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    quicFinishApplication(t, l);
}
