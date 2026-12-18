#include "structure.h"

void reverseserverTunnelUpStreamResume(tunnel_t *t, line_t *line)
{
    reverseserverSetOutputPaused(t, line, false);
}
