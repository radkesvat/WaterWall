#include "structure.h"

void reverseserverTunnelDownStreamPause(tunnel_t *t, line_t *user_line)
{
    reverseserverSetOutputPaused(t, user_line, true);
}
