#include "structure.h"

void reverseserverTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    reverseserverSetOutputPaused(t, line, true);
}
