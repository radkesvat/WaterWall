#include "structure.h"

void kcpserverTunnelDownStreamResume(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
        return;
    kcpserverSetCarrierReadHold(ls->session, false);
    if (ls->carrier->carrier_read_holds == 0)
    {
        kcpserverRelayToCarrier(ls->carrier, tunnelPrevDownStreamResume);
    }
}
