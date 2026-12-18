#include "structure.h"

void reverseserverTunnelUpStreamPause(tunnel_t *t, line_t *line)
{
    reverseserverSetOutputPaused(t, line, true);
}
