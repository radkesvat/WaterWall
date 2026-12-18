#include "structure.h"

void halfduplexserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    if (ls->state == kCsServiceFinishPending)
        halfduplexserverCleanup(t, l);
    else
        halfduplexserverCloseGroup(t, l, l, NULL);
}
