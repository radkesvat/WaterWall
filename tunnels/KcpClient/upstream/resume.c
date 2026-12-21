#include "structure.h"

void kcpclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    kcpclientSetReadHold(t, l, false);
}
