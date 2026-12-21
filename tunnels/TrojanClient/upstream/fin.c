#include "internal.h"

void trojanclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    trojanclientCloseLine(t, l, kTrojanClientCloseFromPrev);
}
