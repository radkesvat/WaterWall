#include "structure.h"

void kcpserverTunnelDownStreamPause(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
        return;
    tunnelCancelFeedback(&ls->session->output.resume_reads);
    kcpserverSetCarrierReadHold(ls->session, true);
    kcpserverRelayToCarrier(ls->carrier, tunnelPrevDownStreamPause);
}
