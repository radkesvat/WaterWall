#include "structure.h"

void rdpserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    rdpserverFrontPause(t, l, true);
}
