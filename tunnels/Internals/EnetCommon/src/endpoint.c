#include "EnetCommon/endpoint.h"

#include "EnetCommon/driver.h"
#include "EnetCommon/session.h"

#include "../../session_output.h"
#include "loggers/network_logger.h"

typedef struct enet_association_s enet_association_t;

typedef struct enet_endpoint_worker_s
{
    enet_association_t *associations; /* every session root of this worker, including detached drains */
    bool                quiescing;
} enet_endpoint_worker_t;

typedef struct enet_endpoint_tstate_s
{
    enet_settings_t         settings; /* immutable after construction */
    enet_endpoint_role_t    role;
    const enet_output_t    *output;
    atomic_bool             stopping;
    wid_t                   workers_count;
    enet_endpoint_worker_t *workers;
} enet_endpoint_tstate_t;

typedef enum enet_line_role_e
{
    kEnetApplicationLine = 1,
    kEnetCarrierLine,
} enet_line_role_t;

typedef struct enet_endpoint_lstate_s
{
    enet_association_t *association;
    enet_line_role_t    role;
} enet_endpoint_lstate_t;

/* Stable until the session's final reference runs destroy_user. */
struct enet_association_s
{
    tunnel_t              *tunnel;
    line_t                *application; /* client: borrowed. server: owned, NULL until ENet admits the peer */
    line_t                *carrier;     /* client: owned. server: borrowed */
    enet_session_t        *session;     /* stable through the last slot cleanup */
    enet_association_t    *prev;
    enet_association_t    *next;
    session_output_t       output;
    tunnel_feedback_wait_t resume_feedback;
    wid_t                  wid;
    bool                   carrier_established;
    bool                   application_established;
    bool                   carrier_paused;     /* carrier asks the stream producer to stop */
    bool                   producer_paused;    /* combined hold last sent to the stream producer */
    bool                   application_paused; /* stream consumer asks the carrier to stop reads */
};

/* A native session can terminate before an already queued companion event. Each attached slot keeps
 * the dead session and its association valid through its own ordered cleanup. The dispatcher owns line
 * lifetime, including Init cancellation and the race between a local close and a received Finish. */
static void endpointAttach(enet_association_t *a, line_t *line, enet_line_role_t role)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, a->tunnel);
    enetSessionRetain(a->session);
    *ls = (enet_endpoint_lstate_t) {.association = a, .role = role};
}

/* Detach protocol ownership before the last native call. The exact
 * slot keeps its session reference until WW cleanup. */
static enet_session_t *endpointTake(tunnel_t *t, line_t *line)
{
    enet_endpoint_lstate_t *ls   = lineGetState(line, t);
    enet_association_t     *a    = ls->association;
    line_t                **link = ls->role == kEnetApplicationLine ? &a->application : &a->carrier;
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
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    if (! ls->association)
        return; // Local refusal before session publication.
    enet_session_t *session = endpointTake(t, line);
    lineZeroState(ls, sizeof(*ls));
    if (reason == kLineCleanupAbort)
        enetSessionAbort(session, kEnetSessionAborted);
    enetSessionRelease(session);
}

static bool endpointAdmissionOpen(const enet_endpoint_tstate_t *ts, wid_t wid)
{
    return ! atomicLoadRelaxed(&ts->stopping) && ! ts->workers[wid].quiescing;
}

/* Session callbacks always run outside the native driver. */

static bool associationAdmitDrive(void *user)
{
    enet_association_t *a = user;
    return sessionAdmitDrive(a->tunnel, a->carrier, a->application);
}

static session_output_result_t associationCheckOutput(void *user, bool wire, unsigned sent, bool terminal)
{
    enet_association_t *a      = user;
    line_t             *target = wire ? a->carrier : a->application;
    return sessionOutputCheck(&a->output, target, wire, a->application_paused, sent, terminal);
}

static void associationEmit(void *user, sbuf_t *packet)
{
    enet_association_t *a       = user;
    line_t             *carrier = a->carrier;
    assert(carrier != NULL); /* A finishing carrier drains only decoded input. */
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->carrier_payload(a->tunnel, carrier, packet);
}

static void associationPayload(void *user, sbuf_t *payload)
{
    enet_association_t *a           = user;
    line_t             *application = a->application;
    assert(application != NULL); /* The session delivers after promotion and drops data after application Finish. */
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->application_payload(a->tunnel, application, payload);
}

static void resumeProducer(void *user)
{
    enet_association_t           *a  = user;
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (! endpointAdmissionOpen(ts, a->wid) || ! sessionOutputCanResume(&a->output, a->carrier, a->application) ||
        a->carrier_paused || enetSessionIsPressured(a->session))
        return;
    a->producer_paused = false;
    ts->output->application_resume(a->tunnel, a->application);
}

static void associationPressure(void *user, bool send_hold)
{
    enet_association_t *a      = user;
    const bool paused = send_hold || a->carrier_paused;
    sessionGateProducer(a->tunnel, a->application, a->output.client, send_hold);
    if (a->application == NULL || a->producer_paused == paused ||
        ! tunnelCanSend(a->tunnel, a->application, ! a->output.client))
        return;
    if (! paused)
    {
        /* A carrier write or an older application callback can still
         * impose pressure. Both slots cancel this decision on detach. */
        const enet_endpoint_tstate_t *ts      = tunnelGetState(a->tunnel);
        const bool                    waiting = tunnelAfterLinkedPayload(
            a->application, a->carrier, ts->role == kEnetClientEndpoint, &a->resume_feedback, resumeProducer, a);
        discard waiting;
        return;
    }
    a->producer_paused               = true;
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    ts->output->application_pause(a->tunnel, a->application);
}

/* ENet admitted the peer. Let the node prepare its owned service line, then publish and initialize it. */
static void serverPromote(enet_association_t *a)
{
    tunnel_t               *t  = a->tunnel;
    enet_endpoint_tstate_t *ts = tunnelGetState(t);
    if (! endpointAdmissionOpen(ts, a->wid))
    {
        enetSessionAbort(a->session, kEnetSessionAborted);
        return;
    }
    line_t                 *service    = ts->output->create_application(t, a->carrier);
    a->application                     = service;
    endpointAttach(a, service, kEnetApplicationLine);
    /* The carrier handler or native owner callback encloses promotion.
     * Service feedback waits. Init precedes pressure and stream bytes. */
    tunnelNextUpstreamInit(t, service);
    associationPressure(a, enetSessionIsPressured(a->session));
}

static void associationConnected(void *user)
{
    enet_association_t           *a  = user;
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (ts->role == kEnetServerEndpoint)
    {
        serverPromote(a);
    }
}

static void associationTerminal(void *user, enet_session_result_t result)
{
    enet_association_t     *a           = user;
    tunnel_t               *t           = a->tunnel;
    enet_endpoint_tstate_t *ts          = tunnelGetState(t);
    const bool              client      = ts->role == kEnetClientEndpoint;
    line_t                 *application = a->application;
    enet_session_t         *session     = a->session;

    if (result != kEnetSessionClosed && result != kEnetSessionPeerClosed && result != kEnetSessionAborted)
    {
        LOGD("Enet%s: session ended (result %d)", client ? "Client" : "Server", (int) result);
    }

    /* The session has stopped all native work. Unlink it before either close can run another callback. */
    tunnelCancelFeedback(&a->resume_feedback);
    sessionOutputCancel(&a->output);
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
            enetSessionHasUndeliveredStream(session) && ! tunnelStreamReaderGone(t, application, ! client);
        if (lost_stream || result == kEnetSessionCapacityFailure || result == kEnetSessionProtocolFailure)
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
    enetSessionRelease(session); /* worker inventory */
}

static void associationDestroyUser(void *user)
{
    enet_association_t *a = user;
    assert(a->application == NULL && a->carrier == NULL);
    memoryFree(a);
}

/* Creates the association with its session and publishes it in the worker's inventory. */
static enet_association_t *associationCreate(tunnel_t *t, wid_t wid, line_t *application, line_t *carrier)
{
    enet_endpoint_tstate_t *ts         = tunnelGetState(t);
    enet_association_t     *a          = memoryAllocateZero(sizeof(*a));
    a->tunnel                          = t;
    a->application                     = application;
    a->carrier                         = carrier;
    a->wid                             = wid;
    const enet_session_config_t config = {
        .settings = ts->settings,
        .client   = ts->role == kEnetClientEndpoint,
        .pool     = getWorkerBufferPool(wid),
        .loop     = getWorkerLoop(wid),
    };
    const enet_session_callbacks_t callbacks = {
        .admit        = associationAdmitDrive,
        .check_output = associationCheckOutput,
        .emit         = associationEmit,
        .payload      = associationPayload,
        .connected    = associationConnected,
        .pressure     = associationPressure,
        .terminal     = associationTerminal,
        .destroy_user = associationDestroyUser,
    };
    a->session = enetSessionCreate(&config, &callbacks, a);
    if (a->session == NULL)
    {
        memoryFree(a);
        return NULL;
    }
    a->output =
        (session_output_t) {.owner = t, .client = config.client, .run = enetSessionContinue, .session = a->session};
    enet_endpoint_worker_t *worker = &ts->workers[wid];
    a->next                        = worker->associations;
    if (a->next != NULL)
    {
        a->next->prev = a;
    }
    worker->associations = a;
    if (application != NULL)
        endpointAttach(a, application, kEnetApplicationLine);
    endpointAttach(a, carrier, kEnetCarrierLine);
    return a;
}

bool enetEndpointPrepareInit(tunnel_t *t, line_t *line)
{
    enet_endpoint_tstate_t *ts  = tunnelGetState(t);
    const wid_t             wid = lineGetWID(line);
    assert(lineIsOnCurrentWorker(line) && wid < ts->workers_count);
    address_context_t *destination = lineGetDestinationAddressContext(line);
    const uint8_t      transport =
        ts->role == kEnetClientEndpoint ? kAddressContextTransportTcp : kAddressContextTransportUdp;
    if (! endpointAdmissionOpen(ts, wid))
        return false;
    if (addresscontextSelectTransport(destination, transport) == 0)
    {
        tunnelLogTransportRefusal(t, destination, transport);
        return false;
    }
    addresscontextSetTransportOffer(destination, transport);
    return true;
}

bool enetEndpointStartClient(tunnel_t *t, line_t *application, line_t *carrier)
{
    const wid_t wid = lineGetWID(application);
    assert(((enet_endpoint_tstate_t *) tunnelGetState(t))->role == kEnetClientEndpoint && lineGetWID(carrier) == wid);
    enet_association_t *a = associationCreate(t, wid, application, carrier);
    if (a == NULL)
    {
        return false;
    }
    /* The fresh carrier's Init and first datagrams queue behind application Init. */
    tunnelNextUpstreamInit(t, carrier);
    enetSessionStart(a->session);
    return true;
}

bool enetEndpointAttachServer(tunnel_t *t, line_t *carrier)
{
    /* The incoming normal line belongs to the UDP source. The service line waits for ENet's connect event. */
    assert(((enet_endpoint_tstate_t *) tunnelGetState(t))->role == kEnetServerEndpoint);
    return associationCreate(t, lineGetWID(carrier), NULL, carrier) != NULL;
}

void enetEndpointStartServer(tunnel_t *t, line_t *carrier)
{
    enet_endpoint_lstate_t *ls = lineGetState(carrier, t);
    assert(ls->role == kEnetCarrierLine && ls->association != NULL);
    enetSessionStart(ls->association->session);
}

void enetEndpointApplicationPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetApplicationLine && ls->association != NULL);
    /* The session admits the complete payload before a pressure or output callback can reenter. */
    enetSessionSend(ls->association->session, buf);
}

void enetEndpointCarrierPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetCarrierLine && ls->association != NULL);
    enetSessionInput(ls->association->session, buf);
}

void enetEndpointApplicationEst(tunnel_t *t, line_t *line)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetApplicationLine && ls->association != NULL);
    enet_association_t           *a  = ls->association;
    const enet_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(ts->role == kEnetServerEndpoint && ts->output->carrier_est != NULL);
    if (enetSessionIsAlive(a->session) && a->carrier != NULL && ! a->application_established &&
        tunnelCanSend(t, line, true) && tunnelCanSend(t, a->carrier, false))
    {
        a->application_established = true;
        ts->output->carrier_est(t, a->carrier);
    }
}

void enetEndpointCarrierEst(tunnel_t *t, line_t *line)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetCarrierLine && ls->association != NULL);
    enet_association_t           *a  = ls->association;
    const enet_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(ts->role == kEnetClientEndpoint && ts->output->application_est != NULL);
    if (! enetSessionIsAlive(a->session) || a->carrier_established || ! tunnelCanSend(t, line, true))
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
    enet_association_t *a           = user;
    tunnel_t           *t           = a->tunnel;
    line_t             *application = a->application;
    const bool          upstream    = ! a->output.client;
    if (! tunnelDispatchHasTime(a->carrier) || ! tunnelDispatchAdmitCallback(application, t))
        return;
    if (tunnelStreamReaderGone(t, application, upstream))
    {
        enetSessionAbort(a->session, kEnetSessionAborted);
        return;
    }
    if (a->application_paused)
        return;
    sbuf_t *buffer = enetSessionTakeReceived(a->session);
    if (! enetSessionIsAlive(a->session))
        return;
    if (buffer && tunnelSubmitPayload(t, application, upstream, buffer, NULL, NULL) == kTunnelPayloadRefused)
        enetSessionAbort(a->session, kEnetSessionCapacityFailure);
    else if (! enetSessionHasUndeliveredStream(a->session))
        enetSessionAbort(a->session, kEnetSessionAborted);
    else if (! sessionAwaitReceive(&a->output, a->carrier, application, false, drainReceived, a))
        enetSessionAbort(a->session, kEnetSessionAborted);
}

static void resumeCarrier(void *user)
{
    enet_association_t           *a  = user;
    const enet_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    if (! endpointAdmissionOpen(ts, a->wid) ||
        ! sessionReleaseCarrierReads(&a->output, a->carrier, a->application, &a->application_paused))
        return;
    ts->output->carrier_resume(a->tunnel, a->carrier);
}

void enetEndpointSetApplicationPaused(tunnel_t *t, line_t *line, bool paused)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetApplicationLine && ls->association != NULL);
    enet_association_t           *a  = ls->association;
    const enet_endpoint_tstate_t *ts = tunnelGetState(t);
    if (! enetSessionIsAlive(a->session) || a->carrier == NULL)
        return;
    if (tunnelFinishIsDeferred(t, a->carrier))
    {
        a->application_paused = paused;
        if (! sessionAwaitReceive(&a->output, a->carrier, line, paused, drainReceived, a))
            enetSessionAbort(a->session, kEnetSessionAborted);
        return;
    }
    if (paused)
    {
        tunnelCancelFeedback(&a->output.resume_reads);
        a->application_paused = true;
        ts->output->carrier_pause(t, a->carrier);
    }
    else
        sessionOutputAllowReads(&a->output, a->carrier, line, resumeCarrier, a);
}

void enetEndpointSetCarrierPaused(tunnel_t *t, line_t *line, bool paused)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetCarrierLine && ls->association != NULL);
    enet_association_t *a = ls->association;
    if (! enetSessionIsAlive(a->session))
        return;
    a->carrier_paused = paused;
    associationPressure(a, enetSessionIsPressured(a->session));
}

void enetEndpointApplicationFinish(tunnel_t *t, line_t *line)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetApplicationLine && ls->association != NULL);
    enet_association_t     *a       = ls->association;
    enet_endpoint_tstate_t *ts                = tunnelGetState(t);
    const bool release_read_hold = a->application_paused;
    a->application_paused        = false;
    enet_session_t *session                   = endpointTake(t, line);
    if (enetSessionIsAlive(session))
    {
        if (a->carrier == NULL || tunnelFinishIsDeferred(t, a->carrier) || ! endpointAdmissionOpen(ts, a->wid))
            enetSessionAbort(session, kEnetSessionAborted);
        else
        {
            enetSessionAppFinishAt(session, tunnelFinishTimeMS(t, line));
            /* A detached application cannot release its hold. Admit ACKs for the remaining drain. */
            if (release_read_hold && enetSessionIsAlive(session) && a->carrier != NULL &&
                endpointAdmissionOpen(ts, a->wid))
                ts->output->carrier_resume(t, a->carrier);
        }
    }
}

void enetEndpointCarrierFinish(tunnel_t *t, line_t *line)
{
    enet_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kEnetCarrierLine && ls->association != NULL);
    enet_association_t *a       = ls->association;
    enet_session_t     *session = a->session;
    if (! enetSessionIsAlive(session))
        return;
    const enet_endpoint_tstate_t *ts = tunnelGetState(t);
    line_t                       *application = a->application;
    if (endpointAdmissionOpen(ts, a->wid) && application && tunnelDispatchAdmitCallback(application, t) &&
        ! tunnelStreamReaderGone(t, application, ! a->output.client))
    {
        enetSessionCarrierFinish(session);
        if (enetSessionHasUndeliveredStream(session))
        {
            tunnelCancelFeedback(&a->resume_feedback);
            if (! sessionBeginReceive(&a->output, line, application, &a->application_paused, drainReceived, a))
                enetSessionAbort(session, kEnetSessionAborted);
            else if (! a->producer_paused)
                ts->output->application_pause(t, application);
            return;
        }
    }
    endpointTake(t, line);
    enetSessionAbort(session, kEnetSessionAborted);
}

static void endpointOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    enet_endpoint_tstate_t *ts = tunnelGetState(t);
    atomicStoreRelaxed(&ts->stopping, true);
}

static void endpointOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard                 context;
    enet_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid) && wid < ts->workers_count);
    ts->workers[wid].quiescing = true;
    for (enet_association_t *a = ts->workers[wid].associations; a != NULL; a = a->next)
    {
        tunnelCancelFeedback(&a->resume_feedback);
        sessionOutputCancel(&a->output);
        enetSessionQuiesce(a->session);
    }
}

static void endpointOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    endpointOnWorkerQuiesce(t, wid, context);
    enet_endpoint_tstate_t *ts = tunnelGetState(t);
    /* Shutdown does not wait for graceful deadlines. Each abort removes its entry and closes both attached slots. */
    while (ts->workers[wid].associations != NULL)
    {
        enetSessionAbort(ts->workers[wid].associations->session, kEnetSessionAborted);
    }
}

static void endpointOnDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    enet_endpoint_tstate_t *ts = tunnelGetState(t);
    for (wid_t wid = 0; wid < ts->workers_count; ++wid)
    {
        if (UNLIKELY(ts->workers[wid].associations != NULL))
        {
            LOGF("Enet%s: session roots remain at destruction", ts->role == kEnetClientEndpoint ? "Client" : "Server");
            abortProgramNow(1);
        }
    }
    memoryFree(ts->workers);
    tunnelDestroy(t);
}

tunnel_t *enetEndpointCreate(node_t *node, enet_endpoint_role_t role, const enet_output_t *output)
{
    assert(role != kEnetServerEndpoint || output->create_application != NULL);
    tunnel_t *t = tunnelCreate(node, sizeof(enet_endpoint_tstate_t), sizeof(enet_endpoint_lstate_t));
    if (! t)
    {
        return NULL;
    }
    enet_endpoint_tstate_t *ts        = tunnelGetState(t);
    const char             *node_type = role == kEnetClientEndpoint ? "EnetClient" : "EnetServer";
    ts->role                          = role;
    ts->output                        = output;
    if (! enetSettingsParse(&ts->settings, node->node_settings_json, node_type))
    {
        tunnelDestroy(t);
        return NULL;
    }
    if (! enetDriverInstall(&memoryAllocate, &memoryFree))
    {
        LOGF("%s: ENet refused the WaterWall allocator", node_type);
        tunnelDestroy(t);
        return NULL;
    }
    atomic_init(&ts->stopping, false);
    ts->workers_count   = getWorkersCount();
    ts->workers         = memoryAllocateZero(sizeof(*ts->workers) * ts->workers_count);
    t->onLineCleanup    = endpointDetach;
    t->onQuiesceRequest = endpointOnQuiesceRequest;
    t->onWorkerQuiesce  = endpointOnWorkerQuiesce;
    t->onWorkerStop     = endpointOnWorkerStop;
    t->onDestroy        = endpointOnDestroy;
    return t;
}
