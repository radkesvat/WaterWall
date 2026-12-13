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
    if (! carrier->active || ! lineIsAlive(carrier->line))
    {
        return;
    }
    line_t *line = carrier->line;
    lineRef(line);
    callback(carrier->tunnel, line);
    lineUnref(line);
}

static void deliverServicePressure(kcpserver_session_t *session, bool paused)
{
    line_t *service = session->service;
    if (service == NULL || ! session->init_entered || ! session->carrier->active || ! lineIsAlive(service))
    {
        return;
    }
    session->service_paused = paused;
    discard lineCallWithRef(
        service, paused ? tunnelNextUpStreamPause : tunnelNextUpStreamResume, session->carrier->tunnel);
}

void kcpserverSessionPressure(void *user, bool paused)
{
    kcpserver_session_t *session = user;
    if (! session->carrier->transport_paused && session->service_paused != paused)
    {
        deliverServicePressure(session, paused);
    }
}

static void relayCarrierPressure(kcpserver_session_t *session)
{
    if (! kcpSessionIsPressured(session->engine))
    {
        /* Re-read after each sibling callback and relay repeats when the local hold allows it. */
        deliverServicePressure(session, session->carrier->transport_paused);
    }
    else if (! session->service_paused && kcpSessionIsReady(session->engine))
    {
        /* A sibling callback acquired the local hold before this service received its first Pause.
         * During Init, leave the initial notification to the startup path. */
        deliverServicePressure(session, true);
    }
}

static void deliverCarrierEst(kcpserver_session_t *session)
{
    line_t *service = session->service;
    if (service == NULL || ! session->init_entered || ! lineIsAlive(service) || session->carrier_est_delivered)
    {
        return;
    }
    session->carrier_est_delivered = true;
    lineRef(service);
    tunnelNextUpStreamEst(session->carrier->tunnel, service);
    lineUnref(service);
}

void kcpserverStartService(kcpserver_session_t *session)
{
    kcpserver_carrier_t *carrier = session->carrier;
    kcp_session_t       *engine  = session->engine;
    session->init_entered        = true;
    if (lineCallWithRef(session->service, tunnelNextUpStreamInit, carrier->tunnel))
    {
        /* Init may fill the KCP queue under a pending carrier Pause, then release the carrier hold. */
        if (! session->service_paused && (carrier->transport_paused || kcpSessionIsPressured(engine)))
        {
            deliverServicePressure(session, true);
        }
        if (carrier->transport_established)
        {
            deliverCarrierEst(session);
        }
    }
    /* A service can Finish inside Init or Pause. Its independent engine still owes accepted output. */
    if (kcpSessionIsAlive(engine))
    {
        kcpSessionSetReady(engine);
        kcpSessionStart(engine);
    }
}

void kcpserverRelayToServices(kcpserver_carrier_t *carrier, kcpserver_relay_t relay)
{
    /* The engine owns its session until sessionDestroyed. A callback can detach or retire any sibling. */
    kcpserver_session_t *sessions[kKcpMaximumSessions];
    size_t               count = 0;
    for (kcpserver_session_t *session = carrier->sessions; session != NULL; session = session->next)
    {
        sessions[count++] = session;
        kcpSessionRetain(session->engine);
    }
    for (size_t i = 0; i < count; ++i)
    {
        kcpserver_session_t *session = sessions[i];
        if (kcpSessionIsAlive(session->engine))
        {
            if (relay == kKcpRelayPressure)
            {
                relayCarrierPressure(session);
            }
            else
            {
                deliverCarrierEst(session);
            }
        }
        kcpSessionRelease(session->engine);
    }
}
