#include "structure.h"

void kcpserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerCarrier && ls->carrier != NULL);
    kcpserverRelayToServices(ls->carrier, false);
}
