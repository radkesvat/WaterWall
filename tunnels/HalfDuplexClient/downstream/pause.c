#include "structure.h"

void halfduplexclientTunnelDownstreamPause(tunnel_t *t, line_t *l)
{
    halfduplexclientSetNextPaused(t, l, true);
}
