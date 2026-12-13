#include "structure.h"

void reverseserverTunnelUpStreamPause(tunnel_t *t, line_t *reverse_line)
{
    reverseserverSetOutputPaused(t, reverse_line, true);
}
