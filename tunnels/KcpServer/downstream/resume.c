#include "structure.h"

static void resumeCarrier(void *user)
{
    kcpserver_session_t *session = user;
    kcpserverSetCarrierReadHold(session, false);
    sessionOutputResume(&session->output, session->service);
    if (session->carrier->carrier_read_holds == 0)
        kcpserverRelayToCarrier(session->carrier, tunnelPrevDownstreamResume);
}

void kcpserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
        return;
    sessionOutputAllowReads(&ls->session->output, ls->carrier->line, l, resumeCarrier, ls->session);
}
