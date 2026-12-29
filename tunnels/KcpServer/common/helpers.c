#include "structure.h"

#include "loggers/network_logger.h"

static bool carrierCanDrain(const kcpserver_carrier_t *carrier)
{
    const kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    return carrier->active && lineCanStartWork(carrier->line, carrier->tunnel) && ! ts->workers[carrier->wid].quiescing;
}

static void releaseServiceReadHold(kcpserver_session_t *session, bool resume)
{
    assert(session->service == NULL);
    if (! session->carrier_read_held)
    {
        return;
    }
    kcpserver_carrier_t *carrier = session->carrier;
    kcpserverSetCarrierReadHold(session, false);
    if (resume && carrier->carrier_read_holds == 0 && carrierCanDrain(carrier))
    {
        tunnelReleaseUpstreamInput(carrier->tunnel, carrier->line);
    }
}

static void resumeCarrierForDrain(void *user)
{
    kcpserver_session_t *session = user;
    releaseServiceReadHold(session, true);
    if (kcpSessionIsAlive(session->engine) && ! carrierCanDrain(session->carrier))
    {
        kcpSessionAbort(session->engine, kKcpAborted);
    }
}

void kcpserverFinishService(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    kcpserver_session_t *session = ls->session;
    if (session->service == NULL)
    {
        return;
    }
    kcp_session_t *engine = session->engine;
    sessionOutputCancel(&session->output, session->carrier->line, session->service);
    session->service = NULL;
    // WW releases the slot's engine reference after this callback.
    if (carrierCanDrain(session->carrier))
        kcpSessionAppFinish(engine, tunnelFinishTimeMS(t, l), resumeCarrierForDrain);
    else
        kcpSessionAbort(engine, kKcpAborted);
}

static void sessionDestroyed(void *user)
{
    kcpserver_session_t *session = user;
    assert(session->service == NULL && ! session->carrier_read_held);
    kcpserverCarrierRelease(session->carrier);
    memoryFree(session);
}

static void sessionTerminal(void *user, kcp_result_t result)
{
    kcpserver_session_t *session = user;
    sessionOutputCancel(&session->output, session->carrier->line, session->service);
    kcpserver_carrier_t *carrier = session->carrier;
    if (session->prev != NULL)
    {
        session->prev->next = session->next;
    }
    else
    {
        assert(carrier->sessions == session);
        carrier->sessions = session->next;
    }
    if (session->next != NULL)
    {
        session->next->prev = session->prev;
    }
    session->prev = session->next = NULL;
    assert(carrier->session_count > 0);
    --carrier->session_count;
    line_t *service  = session->service;
    session->service = NULL;
    if (service != NULL)
        lineRef(service);
    releaseServiceReadHold(session, carrier->sessions != NULL || carrier->pending);
    if (result != kKcpConfirmed && result != kKcpPeerDrained && result != kKcpAborted)
    {
        LOGD("KcpServer: session aborted (result %d)", (int) result);
    }
    if (carrier->active && carrier->sessions == NULL && ! carrier->pending)
    {
        kcpserverCarrierClose(carrier, true);
    }
    if (service != NULL)
    {
        tunnelFailLine(carrier->tunnel, service);
        lineUnref(service);
    }
    kcpSessionRelease(session->engine); // Carrier session-map ownership.
}

static bool serverAdmitDrive(void *user)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    return carrier->active && sessionAdmitDrive(carrier->tunnel, carrier->line, session->service);
}

static session_output_result_t serverCheckOutput(void *user, bool wire, unsigned sent, bool backlog)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    line_t              *target  = wire ? carrier->line : session->service;
    if (! carrier->active)
        return kSessionOutputWait;
    return sessionOutputCheck(&session->output,
                              target,
                              wire,
                              backlog && session->carrier_read_held,
                              sent,
                              false,
                              backlog,
                              kcpSessionContinue,
                              session->engine);
}

static void sessionEmit(void *user, sbuf_t *packet)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    if (tunnelSubmitPayload(carrier->tunnel, carrier->line, false, packet, NULL, NULL) == kTunnelPayloadRefused)
        tunnelFailLine(carrier->tunnel, carrier->line);
}

static void sessionPayload(void *user, sbuf_t *payload)
{
    kcpserver_session_t *session = user;
    if (tunnelSubmitPayload(session->carrier->tunnel, session->service, true, payload, NULL, NULL) ==
        kTunnelPayloadRefused)
        kcpSessionAbort(session->engine, kKcpCapacityFailure);
}

static bool sessionPeerClose(void *user)
{
    kcpserver_session_t *session = user;
    line_t              *service = session->service;
    if (service != NULL)
    {
        if (tunnelOutputSealed(session->carrier->tunnel, service, true))
            return false;
        sessionOutputCancel(&session->output, session->carrier->line, session->service);
        session->service = NULL;
        sessionCloseDetachedApplication(session->carrier->tunnel, service, false);
    }
    resumeCarrierForDrain(session);
    return true;
}

static void copyServiceContext(line_t *service, line_t *carrier)
{
    lineCopyContext(service, carrier);
    if (lineIsFallback(carrier))
    {
        lineMarkFallback(service);
        if (lineHasPeerWriteShutdown(carrier))
        {
            lineMarkPeerWriteShutdown(service);
        }
    }
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(service), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(service), IP_PROTO_TCP);
    if (linePrefersOrdinaryReadUpstream(carrier))
    {
        linePreferOrdinaryReadUpstream(service);
    }
    if (linePrefersOrdinaryReadDownstream(carrier))
    {
        linePreferOrdinaryReadDownstream(service);
    }
}

void kcpserverPromoteSession(kcpserver_carrier_t *carrier)
{
    kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    assert(carrier->active && carrier->pending && carrier->session_count < kKcpMaximumSessions);
    kcpserver_session_t *session = memoryAllocateZero(sizeof(*session));
    session->carrier             = carrier;
    session->offered_settings    = carrier->offered_settings;
    kcpserverCarrierRetain(carrier);
    const kcp_config_t config = {
        .options = ts->options,
        .pool    = carrier->pool,
        .output  = &session->output,
        .loop    = getWorkerLoop(carrier->wid),
    };
    const kcp_callbacks_t callbacks = {
        .admit        = serverAdmitDrive,
        .check_output = serverCheckOutput,
        .emit         = sessionEmit,
        .payload      = sessionPayload,
        .peer_close   = sessionPeerClose,
        .pressure     = kcpserverSessionPressure,
        .terminal     = sessionTerminal,
        .destroy_user = sessionDestroyed,
    };
    session->output = (session_output_t) {
        .owner = carrier->tunnel, .carrier = carrier->line, .client = false, .shared_carrier = true};
    session->engine = kcpSessionCreate(
        &config, &callbacks, session, false, carrier->client_nonce, carrier->server_nonce, &carrier->pending_settings);
    if (session->engine == NULL)
    {
        kcpserverCarrierRelease(carrier);
        memoryFree(session);
        return;
    }
    line_t *service  = lineCreateForTunnel(carrier->tunnel, carrier->wid);
    session->service = service;
    copyServiceContext(service, carrier->line);
    kcpserver_lstate_t *service_ls = lineGetState(service, carrier->tunnel);
    /* A queued close can outlive map membership. The service slot holds
     * the engine until cleanup, including when a received Finish wins. */
    kcpSessionRetain(session->engine);
    *service_ls   = (kcpserver_lstate_t) {.kind = kKcpServerService, .carrier = carrier, .session = session};
    session->next = carrier->sessions;
    if (session->next != NULL)
    {
        session->next->prev = session;
    }
    carrier->sessions = session;
    ++carrier->session_count;
    carrier->pending = false;
    tunnelWakeCancel(&carrier->pending_timer);
    // READY must enter the carrier before the independent service Init.
    // An admitted packet can still wait behind older carrier feedback.
    kcp_session_t *engine = session->engine;
    if (kcpserverCarrierControl(carrier,
                                kKcpReady,
                                kcpSessionClientNonce(engine),
                                kcpSessionServerNonce(engine),
                                kcpSessionSettings(engine)))
    {
        kcpserverStartService(session);
    }
}
