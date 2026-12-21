#include "structure.h"

#include "loggers/network_logger.h"

/* Transfer the attached slot's reference through the final engine call. */
kcp_session_t *kcpclientDetach(kcpclient_lstate_t *ls)
{
    kcpclient_session_t *session = ls->session;
    tunnelCancelFeedback(&session->resume_feedback);
    tunnelCancelFeedback(&session->output.handoff[ls->role == kKcpClientTransport]);
    tunnelCancelFeedback(&session->output.resume_reads);
    if (ls->role == kKcpClientApplication)
        session->application = NULL;
    else
        session->transport = NULL;
    lineZeroState(ls, sizeof(*ls));
    return session->engine;
}

static void kcpclientLinestateDestroy(tunnel_t *t, line_t *l)
{
    kcpSessionRelease(kcpclientDetach(lineGetState(l, t)));
}

static void resumeApplication(void *user)
{
    kcpclient_session_t *session = user;
    if (session->carrier_paused || kcpSessionIsPressured(session->engine))
        return;
    session->producer_paused = false;
    tunnelPrevDownstreamResume(session->tunnel, session->application);
}

static void signalPressure(kcpclient_session_t *session, bool paused)
{
    if (session->application == NULL || ! kcpSessionIsAlive(session->engine))
        return;
    if (paused)
    {
        session->producer_paused = true;
        tunnelPrevDownstreamPause(session->tunnel, session->application);
        return;
    }
    const bool waiting = tunnelAfterLinkedPayload(
        session->application, session->transport, true, &session->resume_feedback, resumeApplication, session);
    discard waiting;
}

void kcpclientSetCarrierPaused(kcpclient_session_t *session, bool paused)
{
    session->carrier_paused = paused;
    if (! kcpSessionIsPressured(session->engine))
        signalPressure(session, paused);
}

static bool clientReady(void *user, bool wire, unsigned sent, bool backlog)
{
    kcpclient_session_t *session = user;
    line_t              *target  = wire ? session->transport : session->application;
    return sessionOutputReady(&session->output, target, wire, backlog && session->application_read_hold, sent, NULL);
}

static void clientEmit(void *user, sbuf_t *packet)
{
    kcpclient_session_t *session = user;
    tunnelNextUpstreamPayload(session->tunnel, session->transport, packet);
}

static void clientPayload(void *user, sbuf_t *payload)
{
    kcpclient_session_t *session = user;
    tunnelPrevDownstreamPayload(session->tunnel, session->application, payload);
}

static void clientPeerClose(void *user)
{
    kcpclient_session_t *session     = user;
    line_t              *application = session->application;
    if (application != NULL)
    {
        tunnelCancelFeedback(&session->resume_feedback);
        sessionOutputCancel(&session->output);
        session->application = NULL;
        tunnelCloseFrom(session->tunnel, application, kcpclientLinestateDestroy);
    }
    kcpclientReleaseReadHold(user);
}

void kcpclientReleaseReadHold(void *user)
{
    kcpclient_session_t *session   = user;
    const bool           held      = session->application_read_hold;
    session->application_read_hold = false;

    line_t *transport = session->transport;
    kcpclient_tstate_t *ts = tunnelGetState(session->tunnel);
    if (transport == NULL || ! lineCanStartWork(transport, session->tunnel) || atomicLoadRelaxed(&ts->stopping) ||
        ts->workers[session->wid].quiescing)
    {
        kcpSessionAbort(session->engine, kKcpAborted);
        return;
    }
    if (held)
        tunnelNextUpstreamResume(session->tunnel, transport);
}

static void clientPressure(void *user, bool paused)
{
    kcpclient_session_t *session = user;
    /* A pending release still holds the producer. Recheck both reasons
     * after in-flight output and any ACKs have reached their receivers. */
    if (! session->carrier_paused && session->producer_paused != paused)
        signalPressure(session, paused);
}

static void clientTerminal(void *user, kcp_result_t result)
{
    kcpclient_session_t *session     = user;
    tunnel_t            *t           = session->tunnel;
    kcpclient_tstate_t  *ts          = tunnelGetState(t);
    line_t              *application = session->application;
    kcp_session_t       *engine      = session->engine;

    if (result != kKcpConfirmed && result != kKcpPeerDrained)
        LOGD("KcpClient: session aborted (reason %d)", (int) result);

    /* The dead engine cannot admit work. Each published slot holds its own
     * session reference until its managed cleanup or a competing Finish. */
    tunnelCancelFeedback(&session->resume_feedback);
    sessionOutputCancel(&session->output);
    if (session->prev != NULL)
        session->prev->next = session->next;
    else
        ts->workers[session->wid].sessions = session->next;
    if (session->next != NULL)
        session->next->prev = session->prev;
    session->prev = session->next = NULL;
    if (application != NULL)
        tunnelCloseFrom(t, application, kcpclientLinestateDestroy);
    if (session->transport != NULL)
        tunnelCloseFrom(t, session->transport, kcpclientLinestateDestroy);
    kcpSessionRelease(engine);
}

static void clientDestroyUser(void *user)
{
    memoryFree(user);
}

bool kcpclientSessionCreate(tunnel_t *t, line_t *application)
{
    kcpclient_tstate_t *ts  = tunnelGetState(t);
    const wid_t         wid = lineGetWID(application);
    assert(wid < ts->workers_count);
    kcpclient_worker_t *worker         = &ts->workers[wid];
    kcpclient_lstate_t *application_ls = lineGetState(application, t);
    if (atomicLoadRelaxed(&ts->stopping) || worker->quiescing)
        return false;
    address_context_t *application_destination = lineGetDestinationAddressContext(application);
    if (addresscontextSelectTransport(application_destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, application_destination, kAddressContextTransportTcp);
        return false;
    }
    addresscontextSetTransportOffer(application_destination, kAddressContextTransportTcp);

    line_t *transport = lineCreateForTunnel(t, wid);
    lineCopyContext(transport, application);
    address_context_t *destination = lineGetDestinationAddressContext(transport);
    addresscontextSetDestinationPinned(destination, false);
    addresscontextSetResolverDns(destination, false);
    transport->prefer_ordinary_read_upstream   = application->prefer_ordinary_read_upstream;
    transport->prefer_ordinary_read_downstream = application->prefer_ordinary_read_downstream;
    transport->fallback_mode          = application->fallback_mode;
    if (lineHasPeerWriteShutdown(application))
        lineMarkPeerWriteShutdown(transport);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(transport), IP_PROTO_UDP);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);

    kcpclient_session_t *session = memoryAllocateZero(sizeof(*session));
    session->tunnel              = t;
    session->application         = application;
    session->transport           = transport;
    session->wid                 = wid;
    const kcp_config_t config    = {
           .options = ts->options,
           .pool    = lineGetBufferPool(transport),
           .loop    = getWorkerLoop(wid),
    };
    const kcp_callbacks_t callbacks = {
        .ready        = clientReady,
        .emit         = clientEmit,
        .payload      = clientPayload,
        .peer_close   = clientPeerClose,
        .pressure     = clientPressure,
        .terminal     = clientTerminal,
        .destroy_user = clientDestroyUser,
    };
    uint8_t       client_nonce[kKcpNonceSize];
    const uint8_t server_nonce[kKcpNonceSize] = {0};
    kcpNonceGenerate(client_nonce);
    session->engine = kcpSessionCreate(&config, &callbacks, session, true, client_nonce, server_nonce, NULL);
    if (session->engine == NULL)
    {
        memoryFree(session);
        tunnelCloseFrom(t, transport, NULL);
        return false;
    }

    session->output =
        (session_output_t) {.owner = t, .client = true, .run = kcpSessionContinue, .session = session->engine};
    kcpSessionRetain(session->engine); // Application slot.
    *application_ls                  = (kcpclient_lstate_t) {.session = session, .role = kKcpClientApplication};
    kcpclient_lstate_t *transport_ls = lineGetState(transport, t);
    kcpSessionRetain(session->engine); // Carrier slot.
    *transport_ls                    = (kcpclient_lstate_t) {.session = session, .role = kKcpClientTransport};
    session->next                    = worker->sessions;
    if (session->next != NULL)
        session->next->prev = session;
    worker->sessions = session;

    /* From application Init, the fresh transport's Init and HELLO queue in order. */
    tunnelNextUpstreamInit(t, transport);
    kcpSessionStart(session->engine);
    return true;
}
