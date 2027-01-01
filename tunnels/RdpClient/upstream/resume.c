#include "structure.h"

void rdpclientTunnelUpStreamResume(tunnel_t *t, line_t *l)
{
    rdpclientAppPause(t, l, false);
}
