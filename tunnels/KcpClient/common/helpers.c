#include "structure.h"

static void resumeTransport(void *user)
{
    kcpclient_session_t *session = user;
    if (! session->application || ! session->transport || ! kcpSessionIsAlive(session->engine))
        return;
    session->application_read_hold = false;
    sessionOutputResume(&session->output, session->application);
    tunnelNextUpstreamResume(session->tunnel, session->transport);
}

void kcpclientSetReadHold(tunnel_t *t, line_t *l, bool paused)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpclient_session_t *session   = ls->session;
    line_t              *transport = session->transport;
    if (session->application != l || ! kcpSessionIsAlive(session->engine) || transport == NULL)
        return;
    if (paused)
    {
        tunnelCancelFeedback(&session->output.resume_reads);
        session->application_read_hold = true;
        tunnelNextUpstreamPause(t, transport);
    }
    else
        sessionOutputAllowReads(&session->output, transport, l, resumeTransport, session);
}
