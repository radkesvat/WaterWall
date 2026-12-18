#include "structure.h"

void kcpclientSetReadHold(tunnel_t *t, line_t *l, bool paused)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpclient_session_t *session   = ls->session;
    line_t              *transport = session->transport;
    if (session->application != l || ! kcpSessionIsAlive(session->engine) || transport == NULL)
        return;
    session->application_read_hold = paused;
    if (paused)
        tunnelNextUpStreamPause(t, transport);
    else
        tunnelNextUpStreamResume(t, transport);
}
