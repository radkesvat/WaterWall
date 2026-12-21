#include "structure.h"

void reverseserverTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    reverseserverSetOutputPaused(t, line, false);
}
