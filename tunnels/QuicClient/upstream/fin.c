#include "structure.h"

void quicclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    quicFinishApplication(t, l);
}
