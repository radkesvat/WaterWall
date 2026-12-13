#include "structure.h"

void kcpserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    kcpserverSetCarrierReadHold(ls->session, false);
    if (ls->carrier->carrier_read_holds == 0)
    {
        kcpserverRelayToCarrier(ls->carrier, tunnelPrevDownStreamResume);
    }
}
