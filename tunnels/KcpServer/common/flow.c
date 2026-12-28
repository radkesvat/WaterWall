#include "structure.h"

void kcpserverSetCarrierReadHold(kcpserver_session_t *session, bool held)
{
    if (session->carrier_read_held == held)
    {
        return;
    }
    session->carrier_read_held = held;
    if (held)
    {
        ++session->carrier->carrier_read_holds;
    }
    else
    {
        assert(session->carrier->carrier_read_holds > 0);
        --session->carrier->carrier_read_holds;
    }
}

/* Each service owns one share of its carrier's read suspension. */
static void checkService(kcpserver_session_t *session)
{
    kcpserver_carrier_t *carrier = session->carrier;
    if (sessionOutputLevel(carrier->tunnel, session->service, true))
    {
        session->output.release_reads = false;
        kcpserverSetCarrierReadHold(session, true);
        tunnelHoldPressure(carrier->tunnel, carrier->line, true);
    }
    else if (session->carrier_read_held)
        sessionOutputAllowReads(&session->output, session->service);
}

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
    {
        if (line == service && tunnelNotified(t, line, true, kNotifyPressure))
            checkService(session);
        if (line == carrier->line && tunnelNotified(t, line, false, kNotifyPressure | kNotifyTurn))
            kcpserverSessionPressure(session, kcpSessionIsPressured(session->engine));
        if (sessionRecheckProducer(&session->output, line, carrier->line, service) &&
            ! kcpSessionIsPressured(session->engine))
            tunnelReleaseDownstreamInput(t, service);
        if (sessionRecheckReads(&session->output, line, carrier->line, service))
        {
            kcpserverSetCarrierReadHold(session, false);
            if (! carrier->carrier_read_holds)
                tunnelReleaseUpstreamInput(t, carrier->line);
        }
    }
    if (sessionOutputReady(&session->output, carrier->line, service, session->carrier_read_held))
        kcpSessionContinue(session->engine);
}

void kcpserverProtocolProgress(tunnel_t *t, line_t *line)
{
    kcpserver_lstate_t *ls = lineGetState(line, t);
    if (ls->kind == kKcpServerService)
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
    checkService(session);
    kcpSessionSetReady(engine);
    kcpSessionStart(engine);
}
