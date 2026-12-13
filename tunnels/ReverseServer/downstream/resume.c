#include "structure.h"

void reverseserverTunnelDownStreamResume(tunnel_t *t, line_t *user_line)
{
    reverseserverSetOutputPaused(t, user_line, false);
}
