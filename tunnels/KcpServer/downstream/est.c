#include "structure.h"

void kcpserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t  *ls      = lineGetState(l, t);
    kcpserver_session_t *session = ls->session;
    assert(session && ! ls->carrier);
    if (session->service != l || session->service_est_delivered)
        return;
    session->service_est_delivered = true;
    kcpserver_carrier_t *carrier   = session->carrier;
    if (carrier->active)
        tunnelPrevDownstreamEst(t, carrier->line);
}
