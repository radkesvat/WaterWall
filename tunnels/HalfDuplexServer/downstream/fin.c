#include "structure.h"

void halfduplexserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    if (ls->state == kHalfDuplexService)
        halfduplexserverCloseGroup(t, l, l, NULL);
}
