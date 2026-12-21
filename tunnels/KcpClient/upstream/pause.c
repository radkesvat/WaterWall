#include "structure.h"

void kcpclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    kcpclientSetReadHold(t, l, true);
}
