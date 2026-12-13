#include "structure.h"

void reverseserverTunnelUpStreamResume(tunnel_t *t, line_t *reverse_line)
{
    reverseserverSetOutputPaused(t, reverse_line, false);
}
