#include "structure.h"

#include "loggers/network_logger.h"

static bool carrierCanDrain(const kcpserver_carrier_t *carrier)
{
    const kcpserver_tstate_t *ts = tunnelGetState(carrier->tunnel);
    return carrier->active && lineIsAlive(carrier->line) && ! atomicLoadRelaxed(&ts->stopping) &&
           ! ts->workers[carrier->wid].quiescing;
}

static void retireService(kcpserver_session_t *session, bool notify_service)
{
    line_t *service = session->service;
    if (service == NULL)
    {
        return;
    }
    tunnel_t *t      = session->carrier->tunnel;
    session->service = NULL;
    lineRef(service);
    kcpserverLinestateDestroy(lineGetState(service, t));
    if (notify_service && session->init_entered)
    {
        tunnelNextUpStreamFinish(t, service);
    }
    lineDestroy(service);
    lineUnref(service);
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
        kcpserverRelayToCarrier(carrier, tunnelPrevDownStreamResume);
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

void kcpserverFinishService(kcpserver_session_t *session)
{
    kcp_session_t *engine = session->engine;
    kcpSessionRetain(engine);
    /* Destroy the owned service before any carrier callback resumes protocol work. */
    retireService(session, false);
    if (carrierCanDrain(session->carrier))
    {
        kcpSessionAppFinish(engine, resumeCarrierForDrain);
    }
    else
    {
        kcpSessionAbort(engine, kKcpAborted);
    }
    kcpSessionRelease(engine);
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
    retireService(session, true);
    releaseServiceReadHold(session, carrier->sessions != NULL || carrier->pending);
    if (result != kKcpConfirmed && result != kKcpPeerDrained && result != kKcpAborted)
    {
        LOGD("KcpServer: session aborted (result %d)", (int) result);
    }
    if (carrier->active && carrier->sessions == NULL && ! carrier->pending)
    {
        kcpserverCarrierClose(carrier, true);
    }
    kcpSessionRelease(session->engine); // Carrier session-map ownership.
}

static void sessionEmit(void *user, sbuf_t *packet)
{
    kcpserver_session_t *session = user;
    kcpserver_carrier_t *carrier = session->carrier;
    if (! carrier->active)
    {
        bufferpoolReuseBuffer(carrier->pool, packet);
        return;
    }
    line_t *line = carrier->line;
    lineRef(line);
    tunnelPrevDownStreamPayload(carrier->tunnel, line, packet);
    lineUnref(line);
}

static void sessionPayload(void *user, sbuf_t *payload)
{
    kcpserver_session_t *session = user;
    line_t              *service = session->service;
    if (service == NULL || ! session->carrier->active)
    {
        bufferpoolReuseBuffer(session->carrier->pool, payload);
        return;
    }
    assert(session->init_entered);
    lineRef(service);
    tunnelNextUpStreamPayload(session->carrier->tunnel, service, payload);
    lineUnref(service);
}

static void sessionPeerClose(void *user)
{
    kcpserver_session_t *session = user;
    retireService(session, true);
    resumeCarrierForDrain(session);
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
        .loop    = getWorkerLoop(carrier->wid),
    };
    const kcp_callbacks_t callbacks = {
        .emit         = sessionEmit,
        .payload      = sessionPayload,
        .peer_close   = sessionPeerClose,
        .pressure     = kcpserverSessionPressure,
        .terminal     = sessionTerminal,
        .destroy_user = sessionDestroyed,
    };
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
    *service_ls   = (kcpserver_lstate_t) {.kind = kKcpServerService, .carrier = carrier, .session = session};
    session->next = carrier->sessions;
    if (session->next != NULL)
    {
        session->next->prev = session;
    }
    carrier->sessions = session;
    ++carrier->session_count;
    carrier->pending = false;
    wtimerDeleteAndClear(&carrier->pending_timer);
    /* READY can immediately return KCP data or close the carrier. The service exists, but its next side is unopened. */
    kcp_session_t *engine = session->engine;
    kcpSessionRetain(engine);
    kcpserverCarrierControl(
        carrier, kKcpReady, kcpSessionClientNonce(engine), kcpSessionServerNonce(engine), kcpSessionSettings(engine));
    if (kcpSessionIsAlive(engine) && session->service != NULL)
    {
        kcpserverStartService(session);
    }
    kcpSessionRelease(engine);
}
