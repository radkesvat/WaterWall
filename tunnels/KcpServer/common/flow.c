#include "structure.h"

void kcpserverSessionPressure(void *user, bool paused)
{
    kcpserver_session_t *session = user;
    if (session->carrier->active)
        sessionUpdateProducer(&session->output, session->carrier->line, session->service, paused);
}

static void sessionProgress(tunnel_t *t, line_t *line, kcpserver_session_t *session)
{
    kcpserver_carrier_t *carrier = session->carrier;
    line_t              *service = session->service;
    if (! carrier->active || ! kcpSessionIsAlive(session->engine) || ! sessionAdmitDrive(t, carrier->line, service))
        return;
    if (service)
        sessionPairProgress(&session->output, line, carrier->line, service, kcpSessionIsPressured(session->engine));
    if (sessionReaderOutputReady(&session->output, service))
        kcpSessionContinue(session->engine);
}

void kcpserverProtocolProgress(tunnel_t *t, line_t *line)
{
    kcpserver_lstate_t *ls = lineGetState(line, t);
    assert((ls->session != NULL) != (ls->carrier != NULL));
    if (ls->session)
    {
        sessionProgress(t, line, ls->session);
        return;
    }
    // A single carrier notification serves every session. Native progress
    // can detach any of them, including the last owner of a drain.
    kcpserver_session_t *sessions[kKcpMaximumSessions];
    size_t               count = 0;
    for (kcpserver_session_t *session = ls->carrier->sessions; session; session = session->next)
    {
        assert(count < ARRAY_SIZE(sessions));
        kcpSessionRetain(session->engine);
        sessions[count++] = session;
    }
    for (size_t i = 0; i < count; ++i)
    {
        sessionProgress(t, line, sessions[i]);
        kcpSessionRelease(sessions[i]->engine);
    }
}

void kcpserverStartService(kcpserver_session_t *session)
{
    kcpserver_carrier_t *carrier = session->carrier;
    kcp_session_t       *engine  = session->engine;
    sessionLinkCarrier(&session->output, carrier->line, session->service);
    tunnelNextUpstreamInit(carrier->tunnel, session->service);
    kcpSessionSetReady(engine);
    kcpSessionStart(engine);
}
