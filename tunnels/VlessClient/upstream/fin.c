#include "internal.h"

void vlessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vlessclientCloseLine(t, l, kVlessClientCloseFromPrev);
}
