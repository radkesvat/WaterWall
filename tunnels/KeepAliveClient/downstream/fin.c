#include "structure.h"

void keepaliveclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    keepaliveclient_lstate_t *ls = lineGetState(l, t);
    if (ls->reader.remaining != 0 || tunnelInputHasItem(t, l, false))
        tunnelFailLineWithCause(t, l, kLineFailureProtocol, 0);
}
