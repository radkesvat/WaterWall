#include "structure.h"

void rdpserverTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    rdpserverFrontPause(t, l, false);
}
