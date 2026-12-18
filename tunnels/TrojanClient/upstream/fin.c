#include "internal.h"

void trojanclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    trojanclientCloseLine(t, l, kTrojanClientCloseFromPrev);
}
