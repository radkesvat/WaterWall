#include "structure.h"

void kcpclientTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpclient_session_t *session  = ls->session;
    bool                 attached = session->application == l;
    kcp_session_t       *engine   = kcpclientDetach(ls);
    if (attached && kcpSessionIsAlive(engine))
    {
        kcpclient_tstate_t *ts = tunnelGetState(t);
        if (atomicLoadRelaxed(&ts->stopping) || ts->workers[session->wid].quiescing)
            kcpSessionAbort(engine, kKcpAborted);
        else
            kcpSessionAppFinish(engine, kcpclientReleaseReadHold);
    }
    kcpSessionRelease(engine);
}
