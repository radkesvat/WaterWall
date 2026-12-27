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

void kcpserverRelayToCarrier(kcpserver_carrier_t *carrier, TunnelFlowRoutineEst callback)
{
    if (carrier->active)
        callback(carrier->tunnel, carrier->line);
}

static void resumeService(void *user)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    if (! carrier->active || ! session->service || ! tunnelCanSend(carrier->tunnel, session->service, true) ||
        ! tunnelCanSend(carrier->tunnel, carrier->line, false) || carrier->transport_paused ||
        kcpSessionIsPressured(session->engine))
        return;
    session->service_paused = false;
    tunnelNextUpstreamResume(carrier->tunnel, session->service);
}

static void deliverServicePressure(kcpserver_session_t *session, bool paused)
{
    line_t *service = session->service;
    kcpserver_carrier_t *carrier = session->carrier;
    if (service == NULL || ! carrier->active)
        return;
    if (! paused)
    {
        const bool waiting =
            tunnelAfterLinkedPayload(service, carrier->line, false, &session->resume_feedback, resumeService, session);
        discard waiting;
        return;
    }
    // A repeated carrier hold can reach us before the service has
    // consumed its initial Pause and submitted writes. One notification
    // covers that batch. Settled repeats are still relayed.
    if (session->service_paused && tunnelDispatchHasRunnableEntries(service))
        return;
    session->service_paused = true;
    tunnelNextUpstreamPause(carrier->tunnel, service);
}

void kcpserverSessionPressure(void *user, bool paused)
{
    kcpserver_session_t *session = user;
    sessionGateProducer(session->carrier->tunnel, session->service, false, paused);
    if (! session->carrier->transport_paused && session->service_paused != paused)
    {
        deliverServicePressure(session, paused);
    }
}

void kcpserverStartService(kcpserver_session_t *session)
{
    kcpserver_carrier_t *carrier = session->carrier;
    kcp_session_t       *engine  = session->engine;
    /* CONFIRM runs on the carrier. Service Init queues ahead of pressure and data. */
    tunnelNextUpstreamInit(carrier->tunnel, session->service);
    if ((carrier->transport_paused && tunnelCanSend(carrier->tunnel, carrier->line, false)) ||
        kcpSessionIsPressured(engine))
    {
        deliverServicePressure(session, true);
    }
    kcpSessionSetReady(engine);
    kcpSessionStart(engine);
}

void kcpserverRelayToServices(kcpserver_carrier_t *carrier, bool paused)
{
    /* From the carrier handler, every service is a different line. Pressure
     * joins each service's FIFO behind its Init before any sibling runs. */
    carrier->transport_paused = paused;
    for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
    {
        if (! kcpSessionIsPressured(session->engine))
            deliverServicePressure(session, paused);
    }
}
