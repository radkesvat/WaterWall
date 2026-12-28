#include "structure.h"

void kcpserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
        return;
    if (! ls->session->service_est_delivered)
    {
        ls->session->service_est_delivered = true;
        if (ls->carrier->active)
            tunnelPrevDownstreamEst(t, ls->carrier->line);
    }
}
