#include "structure.h"

void halfduplexclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    halfduplexclientSetPrevPaused(t, l, true);
}
