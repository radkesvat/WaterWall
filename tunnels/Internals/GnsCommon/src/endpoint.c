#include "GnsCommon/endpoint.h"

#include "GnsCommon/port.h"
#include "GnsCommon/session.h"

#include "../../session_output.h"
#include "loggers/network_logger.h"

typedef struct gns_association_s gns_association_t;

typedef struct gns_endpoint_worker_s
{
    gns_association_t *associations; /* every session root of this worker, including detached drains */
    bool               quiescing;
} gns_endpoint_worker_t;

typedef struct gns_endpoint_tstate_s
{
    gns_settings_t         settings; /* immutable after construction */
    gns_endpoint_role_t    role;
    const gns_output_t    *output;
    quiescence_gate_t      port_admission;
    wid_t                  workers_count;
    gns_endpoint_worker_t *workers;
} gns_endpoint_tstate_t;

typedef enum gns_line_role_e
{
    kGnsApplicationLine = 1,
    kGnsCarrierLine,
} gns_line_role_t;

typedef struct gns_endpoint_lstate_s
{
    gns_association_t *association;
    gns_line_role_t    role;
} gns_endpoint_lstate_t;

/* Stable until the session's final reference runs destroy_user. */
struct gns_association_s
{
    tunnel_t              *tunnel;
    line_t                *application; /* client: borrowed. server: owned, NULL until GNS admits the peer */
    line_t                *carrier;     /* client: owned. server: borrowed */
    gns_session_t         *session;     /* stable through the last slot cleanup */
    gns_association_t     *prev;
    gns_association_t     *next;
    session_output_t       output;
    tunnel_feedback_wait_t resume_feedback;
    wid_t                  wid;
    bool                   carrier_established;
    bool                   application_established;
    bool                   carrier_write_paused;     /* the UDP adapter asks the stream producer to stop */
    bool                   application_write_paused; /* the stream consumer asks the UDP adapter to stop reads */
    bool                   producer_paused;          /* combined local and carrier hold sent to the producer */
    wloop_deferred_t       start_wake;
    tunnel_feedback_wait_t start_feedback;
    bool                   client_start_pending; /* client: awaiting carrier admission or Resume */
};

/* A native session can terminate before an already queued companion event. Each attached slot keeps
 * the dead session and its association valid through its own ordered cleanup. The dispatcher owns line
 * lifetime, including Init cancellation and the race between a local close and a received Finish. */
static void endpointAttach(gns_association_t *a, line_t *line, gns_line_role_t role)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, a->tunnel);
    gnsSessionRetain(a->session);
    *ls = (gns_endpoint_lstate_t) {.association = a, .role = role};
}

/* Detach protocol ownership before the last native call. The exact
 * slot keeps its session reference until WW cleanup. */
static gns_session_t *endpointTake(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls   = lineGetState(line, t);
    gns_association_t     *a    = ls->association;
    line_t               **link = ls->role == kGnsApplicationLine ? &a->application : &a->carrier;
    if (*link == NULL)
        return a->session; // Native termination already detached this member.
    assert(*link == line);
    tunnelCancelFeedback(&a->resume_feedback);
    sessionOutputCancel(&a->output);
    *link = NULL;
    return a->session;
}

static void endpointDetach(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    if (! ls->association)
        return; // Local refusal before session publication.
    gns_session_t *session = endpointTake(t, line);
    lineZeroState(ls, sizeof(*ls));
    if (reason == kLineCleanupAbort)
        gnsSessionAbort(session, kGnsSessionAborted);
    gnsSessionRelease(session);
}

static bool endpointAdmissionOpen(const gns_endpoint_tstate_t *ts, wid_t wid)
{
    return quiescenceGateIsActive(&ts->port_admission) && ! ts->workers[wid].quiescing;
}

/* Session callbacks. They run after the GNS call has returned. */

static bool associationAdmitDrive(void *user)
{
    gns_association_t *a = user;
    return sessionAdmitDrive(a->tunnel, a->carrier, a->application);
}

static session_output_result_t associationCheckOutput(void *user, bool wire, unsigned sent, bool terminal)
{
    gns_association_t *a      = user;
    line_t            *target = wire ? a->carrier : a->application;
    return sessionOutputCheck(&a->output, target, wire, a->application_write_paused, sent, terminal);
}

static void associationEmit(void *user, sbuf_t *packet)
{
    gns_association_t *a       = user;
    line_t            *carrier = a->carrier;
    assert(carrier != NULL); /* A finishing carrier drains only decoded input. */
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->carrier_payload(a->tunnel, carrier, packet);
}

static void associationPayload(void *user, sbuf_t *payload)
{
    gns_association_t *a           = user;
    line_t            *application = a->application;
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->application_payload(a->tunnel, application, payload);
}

static bool scheduleClientStart(gns_association_t *a);

static void resumeProducer(void *user)
{
    gns_association_t           *a  = user;
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (! endpointAdmissionOpen(ts, a->wid) || ! sessionOutputCanResume(&a->output, a->carrier, a->application) ||
        a->carrier_write_paused || gnsSessionIsPressured(a->session))
        return;
    a->producer_paused = false;
    if (a->client_start_pending && ! scheduleClientStart(a))
        return;
    ts->output->application_resume(a->tunnel, a->application);
}

static void associationPressure(void *user, bool send_hold)
{
    gns_association_t *a = user;
    const bool         paused = send_hold || a->carrier_write_paused;
    sessionGateProducer(a->tunnel, a->application, a->output.client, send_hold);
    if (a->application == NULL || a->producer_paused == paused ||
        ! tunnelCanSend(a->tunnel, a->application, ! a->output.client))
        return;
    if (! paused)
    {
        /* A carrier write or an older application callback can still
         * impose pressure. Both slots cancel this decision on detach. */
        const gns_endpoint_tstate_t *ts      = tunnelGetState(a->tunnel);
        const bool                   waiting = tunnelAfterLinkedPayload(
            a->application, a->carrier, ts->role == kGnsClientEndpoint, &a->resume_feedback, resumeProducer, a);
        discard waiting;
        return;
    }
    a->producer_paused              = true;
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->application_pause(a->tunnel, a->application);
}

static void copyCompanionContext(line_t *companion, const line_t *original, uint8_t protocol)
{
    lineCopyContext(companion, original);
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(companion), protocol);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(companion), protocol);
    if (lineIsFallback(original))
    {
        lineMarkFallback(companion);
        if (lineHasPeerWriteShutdown(original))
        {
            lineMarkPeerWriteShutdown(companion);
        }
    }
    if (linePrefersOrdinaryReadUpstream(original))
    {
        linePreferOrdinaryReadUpstream(companion);
    }
    if (linePrefersOrdinaryReadDownstream(original))
    {
        linePreferOrdinaryReadDownstream(companion);
    }
}

/* GNS admitted the peer. Create the owned service line and open it toward the next node. */
static void serverPromote(gns_association_t *a)
{
    tunnel_t              *t  = a->tunnel;
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    if (! endpointAdmissionOpen(ts, a->wid))
    {
        gnsSessionAbort(a->session, kGnsSessionAborted);
        return;
    }
    line_t *service = lineCreateForTunnel(t, a->wid);
    copyCompanionContext(service, a->carrier, IP_PROTO_TCP);
    a->application = service;
    endpointAttach(a, service, kGnsApplicationLine);
    /* The carrier handler or native owner callback encloses promotion.
     * Service feedback waits. Init precedes pressure and stream bytes. */
    tunnelNextUpstreamInit(t, service);
    associationPressure(a, gnsSessionIsPressured(a->session));
}

static void associationConnected(void *user)
{
    gns_association_t           *a  = user;
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (ts->role == kGnsServerEndpoint)
    {
        serverPromote(a);
    }
}

static void associationTerminal(void *user, gns_session_result_t result)
{
    gns_association_t     *a           = user;
    tunnel_t              *t           = a->tunnel;
    gns_endpoint_tstate_t *ts          = tunnelGetState(t);
    const bool             client      = ts->role == kGnsClientEndpoint;
    line_t                *application = a->application;
    gns_session_t         *session     = a->session;

    if (result != kGnsSessionClosed && result != kGnsSessionPeerClosed && result != kGnsSessionAborted)
    {
        LOGD("Gns%s: session ended (result %d)", client ? "Client" : "Server", (int) result);
    }

    /* The session has stopped all native work. Unlink it before either close can run another callback. */
    tunnelCancelFeedback(&a->resume_feedback);
    sessionOutputCancel(&a->output);
    tunnelCancelFeedback(&a->start_feedback);
    if (wloopDeferPending(&a->start_wake))
        discard wloopDeferCancel(getWorkerLoop(a->wid), &a->start_wake);
    if (a->prev != NULL)
    {
        a->prev->next = a->next;
    }
    else
    {
        ts->workers[a->wid].associations = a->next;
    }
    if (a->next != NULL)
    {
        a->next->prev = a->prev;
    }
    a->prev = a->next = NULL;
    line_t *carrier   = a->carrier;
    a->application = a->carrier = NULL;
    if (carrier)
        lineRef(carrier);
    if (application)
    {
        // Abort can skip the final handoff. A peer that has already
        // closed its edge no longer needs the staged reply.
        const bool lost_stream =
            gnsSessionHasUndeliveredStream(session) && ! tunnelStreamReaderGone(t, application, ! client);
        if (lost_stream || result == kGnsSessionCapacityFailure || result == kGnsSessionProtocolFailure)
            tunnelFailLine(t, application);
        else if (lineCanStartWork(application, t))
            sessionCloseDetachedApplication(t, application, client);
    }
    if (carrier)
    {
        if (tunnelFinishIsDeferred(t, carrier))
            tunnelCompleteFinish(t, carrier);
        else if (lineCanStartWork(carrier, t))
            tunnelCloseFrom(t, carrier);
        lineUnref(carrier);
    }
    gnsSessionRelease(session); /* worker inventory */
}

static void associationDestroyUser(void *user)
{
    gns_association_t *a = user;
    assert(a->application == NULL && a->carrier == NULL);
    memoryFree(a);
}

/* Creates the association with its session and publishes it in the worker's inventory. */
static gns_association_t *associationCreate(tunnel_t *t, wid_t wid, line_t *application, line_t *carrier)
{
    gns_endpoint_tstate_t *ts         = tunnelGetState(t);
    gns_association_t     *a          = memoryAllocateZero(sizeof(*a));
    a->tunnel                         = t;
    a->application                    = application;
    a->carrier                        = carrier;
    a->wid                            = wid;
    const gns_session_config_t config = {
        .settings       = ts->settings,
        .client         = ts->role == kGnsClientEndpoint,
        .wid            = wid,
        .pool           = getWorkerBufferPool(wid),
        .loop           = getWorkerLoop(wid),
        .port_admission = &ts->port_admission,
    };
    const gns_session_callbacks_t callbacks = {
        .admit        = associationAdmitDrive,
        .check_output = associationCheckOutput,
        .emit         = associationEmit,
        .payload      = associationPayload,
        .connected    = associationConnected,
        .pressure     = associationPressure,
        .terminal     = associationTerminal,
        .destroy_user = associationDestroyUser,
    };
    a->session = gnsSessionCreate(&config, &callbacks, a);
    if (a->session == NULL)
    {
        memoryFree(a);
        return NULL;
    }
    a->output =
        (session_output_t) {.owner = t, .client = config.client, .run = gnsSessionContinue, .session = a->session};
    gns_endpoint_worker_t *worker = &ts->workers[wid];
    a->next                       = worker->associations;
    if (a->next != NULL)
    {
        a->next->prev = a;
    }
    worker->associations = a;
    if (application != NULL)
        endpointAttach(a, application, kGnsApplicationLine);
    endpointAttach(a, carrier, kGnsCarrierLine);
    return a;
}

/* Carrier Init and its pressure feedback can both queue. Start native GNS only on an owner turn
 * where the carrier is attached and writable. The original connect/close timers run throughout.
 * A pending wake belongs to the worker inventory and is canceled before terminal cleanup. */
static void startClient(void *user)
{
    gns_association_t           *a       = user;
    const gns_endpoint_tstate_t *ts      = tunnelGetState(a->tunnel);
    line_t                      *carrier = a->carrier;
    if (! a->client_start_pending || ! endpointAdmissionOpen(ts, a->wid) || ! carrier ||
        ! tunnelCanSend(a->tunnel, carrier, true) || a->carrier_write_paused ||
        tunnelFeedbackPending(&a->resume_feedback))
        return;
    // The carrier belongs to this association. Its Init can still be
    // queued behind another line. A detached application may have left
    // bytes to drain, so never require its presence or an application Est.
    const bool attached = tunnelNeighborIsAttached(a->tunnel, carrier, true);
    if (! attached || tunnelPressurePending(a->tunnel, carrier, true))
    {
        const tunnel_decision_kind_t kind = attached ? kTunnelDecisionPressure : kTunnelDecisionInit;
        if (! tunnelDecide(a->tunnel, carrier, true, kind, false, &a->start_feedback, startClient, a))
            gnsSessionAbort(a->session, kGnsSessionAborted);
        return;
    }
    a->client_start_pending = false;
    gnsSessionStart(a->session);
}

static bool scheduleClientStart(gns_association_t *a)
{
    if (tunnelFeedbackPending(&a->start_feedback) || wloopDeferPending(&a->start_wake) ||
        wloopDefer(getWorkerLoop(a->wid), &a->start_wake, startClient, a))
        return true;
    gnsSessionAbort(a->session, kGnsSessionAborted);
    return false;
}

static bool clientAdmit(tunnel_t *t, line_t *application)
{
    gns_endpoint_tstate_t *ts  = tunnelGetState(t);
    const wid_t            wid = lineGetWID(application);
    assert(lineIsOnCurrentWorker(application) && wid < ts->workers_count);
    address_context_t *application_destination = lineGetDestinationAddressContext(application);
    if (! endpointAdmissionOpen(ts, wid))
        return false;
    if (addresscontextSelectTransport(application_destination, kAddressContextTransportTcp) == 0)
    {
        tunnelLogTransportRefusal(t, application_destination, kAddressContextTransportTcp);
        return false;
    }
    addresscontextSetTransportOffer(application_destination, kAddressContextTransportTcp);

    line_t *carrier = lineCreateForTunnel(t, wid);
    copyCompanionContext(carrier, application, IP_PROTO_UDP);
    /* The UDP adapter routes this carrier independently of the application's destination. */
    address_context_t *destination = lineGetDestinationAddressContext(carrier);
    addresscontextSetDestinationPinned(destination, false);
    addresscontextSetResolverDns(destination, false);

    gns_association_t *a = associationCreate(t, wid, application, carrier);
    if (a == NULL)
    {
        tunnelCloseFrom(t, carrier);
        return false;
    }
    a->client_start_pending = true;
    /* Carrier Init queues behind application Init. The wake checks readiness. */
    tunnelNextUpstreamInit(t, carrier);
    discard scheduleClientStart(a);
    return true;
}

void gnsEndpointClientInit(tunnel_t *t, line_t *application)
{
    if (! clientAdmit(t, application))
        tunnelCloseFrom(t, application);
}

void gnsEndpointServerInit(tunnel_t *t, line_t *carrier)
{
    /* The incoming normal line belongs to the UDP source. The service line waits for the native handshake. */
    gns_endpoint_tstate_t *ts  = tunnelGetState(t);
    const wid_t            wid = lineGetWID(carrier);
    assert(lineIsOnCurrentWorker(carrier) && wid < ts->workers_count);
    address_context_t *destination = lineGetDestinationAddressContext(carrier);
    if (! endpointAdmissionOpen(ts, wid))
    {
        tunnelCloseFrom(t, carrier);
        return;
    }
    if (addresscontextSelectTransport(destination, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        tunnelCloseFrom(t, carrier);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportUdp);
    gns_association_t *a = associationCreate(t, wid, NULL, carrier);
    if (a == NULL)
    {
        tunnelCloseFrom(t, carrier);
        return;
    }
    gnsSessionStart(a->session);
}

void gnsEndpointApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    /* The session admits the complete payload before a pressure or output callback can reenter. */
    gnsSessionSend(ls->association->session, buf);
}

void gnsEndpointCarrierPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gnsSessionInput(ls->association->session, buf);
}

void gnsEndpointApplicationEst(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(ts->role == kGnsServerEndpoint && ts->output->carrier_est != NULL);
    if (gnsSessionIsAlive(a->session) && a->carrier != NULL && ! a->application_established &&
        tunnelCanSend(t, line, true) && tunnelCanSend(t, a->carrier, false))
    {
        a->application_established = true;
        ts->output->carrier_est(t, a->carrier);
    }
}

void gnsEndpointCarrierEst(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(ts->role == kGnsClientEndpoint && ts->output->application_est != NULL);
    if (! gnsSessionIsAlive(a->session) || a->carrier_established || ! tunnelCanSend(t, line, true))
        return;
    a->carrier_established = true;
    if (a->application != NULL)
    {
        ts->output->application_est(t, a->application);
    }
}

/* Only a carrier-owned drain turn may hand off the next private buffer.
 * Reader departure can instead wake us on the application line. */
static void drainReceived(void *user)
{
    gns_association_t *a           = user;
    tunnel_t          *t           = a->tunnel;
    line_t            *application = a->application;
    const bool         upstream    = ! a->output.client;
    if (! tunnelDispatchHasTime(a->carrier) || ! tunnelDispatchAdmitCallback(application, t))
        return;
    if (tunnelStreamReaderGone(t, application, upstream))
    {
        gnsSessionAbort(a->session, kGnsSessionAborted);
        return;
    }
    if (a->application_write_paused)
        return;
    sbuf_t *buffer = gnsSessionTakeReceived(a->session);
    if (tunnelSubmitPayload(t, application, upstream, buffer, NULL, NULL) == kTunnelPayloadRefused)
        gnsSessionAbort(a->session, kGnsSessionCapacityFailure);
    else if (! gnsSessionHasUndeliveredStream(a->session))
        gnsSessionAbort(a->session, kGnsSessionAborted);
    else if (! sessionAwaitReceive(&a->output, a->carrier, application, false, drainReceived, a))
        gnsSessionAbort(a->session, kGnsSessionAborted);
}

static void resumeCarrier(void *user)
{
    gns_association_t           *a  = user;
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (! endpointAdmissionOpen(ts, a->wid) ||
        ! sessionReleaseCarrierReads(&a->output, a->carrier, a->application, &a->application_write_paused))
        return;
    ts->output->carrier_resume(a->tunnel, a->carrier);
}

void gnsEndpointSetApplicationPaused(tunnel_t *t, line_t *line, bool paused)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    if (! gnsSessionIsAlive(a->session) || a->carrier == NULL)
        return;
    if (tunnelFinishIsDeferred(t, a->carrier))
    {
        a->application_write_paused = paused;
        if (! sessionAwaitReceive(&a->output, a->carrier, line, paused, drainReceived, a))
            gnsSessionAbort(a->session, kGnsSessionAborted);
        return;
    }
    if (paused)
    {
        tunnelCancelFeedback(&a->output.resume_reads);
        a->application_write_paused = true;
        ts->output->carrier_pause(t, a->carrier);
    }
    else
        sessionOutputAllowReads(&a->output, a->carrier, line, resumeCarrier, a);
}

void gnsEndpointSetCarrierPaused(tunnel_t *t, line_t *line, bool paused)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t *a = ls->association;
    if (! gnsSessionIsAlive(a->session))
        return;
    a->carrier_write_paused = paused;
    associationPressure(a, gnsSessionIsPressured(a->session));
    /* A detached application may still have queued bytes to drain. */
    if (a->client_start_pending && ! paused && endpointAdmissionOpen(tunnelGetState(t), a->wid))
        discard scheduleClientStart(a);
}

void gnsEndpointApplicationFinish(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t     *a       = ls->association;
    gns_endpoint_tstate_t *ts                = tunnelGetState(t);
    const bool release_read_hold = a->application_write_paused;
    a->application_write_paused  = false;
    gns_session_t *session                   = endpointTake(t, line);
    if (gnsSessionIsAlive(session))
    {
        if (a->carrier == NULL || tunnelFinishIsDeferred(t, a->carrier) || ! endpointAdmissionOpen(ts, a->wid))
            gnsSessionAbort(session, kGnsSessionAborted);
        else
        {
            gnsSessionAppFinishAt(session, tunnelFinishTimeMS(t, line));
            if (gnsSessionIsAlive(session) && a->client_start_pending && ! a->carrier_write_paused)
                discard scheduleClientStart(a);
            /* A detached application cannot release its hold. Admit ACKs for the remaining drain. */
            if (release_read_hold && gnsSessionIsAlive(session) && a->carrier != NULL &&
                endpointAdmissionOpen(ts, a->wid))
                ts->output->carrier_resume(t, a->carrier);
        }
    }
}

void gnsEndpointCarrierFinish(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t *a       = ls->association;
    gns_session_t     *session = a->session;
    if (! gnsSessionIsAlive(session))
        return;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    line_t                      *application = a->application;
    if (endpointAdmissionOpen(ts, a->wid) && application && tunnelDispatchAdmitCallback(application, t) &&
        ! tunnelStreamReaderGone(t, application, ! a->output.client))
    {
        gnsSessionCarrierFinish(session);
        if (gnsSessionHasUndeliveredStream(session))
        {
            tunnelCancelFeedback(&a->resume_feedback);
            if (! sessionBeginReceive(&a->output, line, application, &a->application_write_paused, drainReceived, a))
                gnsSessionAbort(session, kGnsSessionAborted);
            else if (! a->producer_paused)
                ts->output->application_pause(t, application);
            return;
        }
    }
    endpointTake(t, line);
    gnsSessionAbort(session, kGnsSessionAborted);
}

static void endpointOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    quiescenceGateClose(&ts->port_admission);
}

static void endpointOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                context;
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    ts->workers[wid].quiescing = true;
    for (gns_association_t *a = ts->workers[wid].associations; a != NULL; a = a->next)
    {
        tunnelCancelFeedback(&a->resume_feedback);
        sessionOutputCancel(&a->output);
        tunnelCancelFeedback(&a->start_feedback);
        if (wloopDeferPending(&a->start_wake))
            discard wloopDeferCancel(getWorkerLoop(wid), &a->start_wake);
        gnsSessionQuiesce(a->session);
    }
}

static void endpointOnQuiesceWait(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    quiescenceGateWaitQuiesced(&ts->port_admission, quiescenceGateYieldThread, NULL);
}

static void endpointOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    endpointOnWorkerQuiesce(t, wid, context);
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    /* Shutdown does not wait for graceful deadlines. Each abort removes its entry and closes both attached slots. */
    while (ts->workers[wid].associations != NULL)
    {
        gnsSessionAbort(ts->workers[wid].associations->session, kGnsSessionAborted);
    }
}

static void endpointOnDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    gns_endpoint_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        if (UNLIKELY(ts->workers[wid].associations != NULL))
        {
            LOGF("Gns%s: session roots remain at destruction", ts->role == kGnsClientEndpoint ? "Client" : "Server");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->workers);
    gnsRuntimeRelease();
    tunnelDestroy(t);
}

tunnel_t *gnsEndpointCreate(node_t *node, gns_endpoint_role_t role, const gns_output_t *output)
{
    tunnel_t *t = tunnelCreate(node, sizeof(gns_endpoint_tstate_t), sizeof(gns_endpoint_lstate_t));
    if (! t)
    {
        return NULL;
    }
    gns_endpoint_tstate_t *ts        = tunnelGetState(t);
    const char            *node_type = role == kGnsClientEndpoint ? "GnsClient" : "GnsServer";
    ts->role                         = role;
    ts->output                       = output;
    if (! gnsSettingsParse(&ts->settings, node->node_settings_json, node_type))
    {
        tunnelDestroy(t);
        return NULL;
    }
    /* The library and the table behind its accept callback are shared by every GNS node of the process. */
    if (! gnsRuntimeAcquire(node_type))
    {
        tunnelDestroy(t);
        return NULL;
    }
    quiescenceGateInit(&ts->port_admission);
    if (UNLIKELY(! quiescenceGateOpen(&ts->port_admission)))
    {
        LOGF("%s: could not open a new port admission gate", node_type);
        abortProgramNow(1);
    }
    ts->workers_count   = getWorkersCount();
    ts->workers         = memoryAllocateZero(sizeof(*ts->workers) * ts->workers_count);
    t->onLineCleanup    = endpointDetach;
    t->onQuiesceRequest = endpointOnQuiesceRequest;
    t->onWorkerQuiesce  = endpointOnWorkerQuiesce;
    t->onQuiesceWait    = endpointOnQuiesceWait;
    t->onWorkerStop     = endpointOnWorkerStop;
    t->onDestroy        = endpointOnDestroy;
    return t;
}
