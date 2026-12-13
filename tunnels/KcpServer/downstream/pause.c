#include "structure.h"

void kcpserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    kcpserverSetCarrierReadHold(ls->session, true);
    kcpserverRelayToCarrier(ls->carrier, tunnelPrevDownStreamPause);
}
