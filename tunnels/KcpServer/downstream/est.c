#include "structure.h"

void kcpserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
        return;
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (! ls->session->service_est_delivered)
    {
        ls->session->service_est_delivered = true;
        kcpserverRelayToCarrier(ls->carrier, tunnelPrevDownStreamEst);
    }
}
