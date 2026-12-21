#include "structure.h"

void halfduplexclientTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    halfduplexclientSetNextPaused(t, l, false);
}
