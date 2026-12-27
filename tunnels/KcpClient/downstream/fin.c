#include "structure.h"

void kcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientTransport && ls->session != NULL);
    line_t        *application = ls->session->application;
    kcp_session_t *engine      = kcpclientDetach(ls);
    // Read EOF can seal the edge while WW still owes the adapter a reply.
    if (application && kcpSessionCanFinishReader(engine) && ! tunnelReceiverPayloadPending(t, application, true))
    {
        ls->session->application = NULL;
        kcpSessionAbort(engine, kKcpAborted);
        tunnelCloseFrom(t, application);
        return;
    }
    kcpSessionAbort(engine, kKcpAborted);
}
