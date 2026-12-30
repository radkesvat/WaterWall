#include "structure.h"

void keepaliveserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveserver_lstate_t *ls = lineGetState(l, t);
    if (ls->reader.remaining != 0 || tunnelInputHasItem(t, l, true))
        tunnelFailLineWithCause(t, l, kLineFailureProtocol, 0);
}
