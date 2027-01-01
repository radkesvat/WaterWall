#include "structure.h"

void kcpclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpclient_session_t *session  = ls->session;
    bool                 attached = session->application == l;
    kcp_session_t       *engine   = kcpclientDetach(ls);
    if (attached && kcpSessionIsAlive(engine))
    {
        // A shutdown request blocks new sessions. An admitted Finish can still send CLOSE.
        if (kcpclientCanDrain(session))
            kcpSessionAppFinish(engine, tunnelFinishTimeMS(t, l));
        else
            kcpSessionAbort(engine, kKcpAborted);
    }
}
