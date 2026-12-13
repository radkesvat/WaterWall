#include "GnsCommon/endpoint.h"

#include "GnsCommon/port.h"
#include "GnsCommon/session.h"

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
    tunnel_t          *tunnel;
    line_t            *application; /* client: borrowed. server: owned, NULL until GNS admits the peer */
    line_t            *carrier;     /* client: owned. server: borrowed, held by one physical reference */
    gns_session_t     *session;     /* NULL once the terminal callback has started */
    buffer_pool_t     *pool;        /* the owner worker's pool; outlives both lines */
    gns_association_t *prev;
    gns_association_t *next;
    wid_t              wid;
    bool               carrier_established;
    bool               application_established;
    bool               carrier_write_paused;     /* the UDP adapter asks the stream producer to stop */
    bool               application_write_paused; /* the stream consumer asks the UDP adapter to stop reads */
    bool               pending_service_pause;    /* server: hold awaiting delivery during promotion */
    bool               client_start_pending;     /* client: carrier Init returned with a write hold */
};

static void endpointLinestateDestroy(gns_endpoint_lstate_t *ls)
{
    lineZeroState(ls, sizeof(*ls));
}

/* Calls one flow routine on a line that can die during the call. The caller touches no state afterwards unless it
 * checks the line or the association again. */
static void endpointSignal(tunnel_t *t, line_t *line, TunnelFlowRoutineEst signal)
{
    lineRef(line);
    signal(t, line);
    lineUnref(line);
}

static bool endpointAdmissionOpen(const gns_endpoint_tstate_t *ts, wid_t wid)
{
    return quiescenceGateIsActive(&ts->port_admission) && ! ts->workers[wid].quiescing;
}

/* Session callbacks. They run after the GNS call has returned. */

static void associationEmit(void *user, sbuf_t *packet)
{
    gns_association_t *a       = user;
    line_t            *carrier = a->carrier;
    assert(carrier != NULL); /* A finishing carrier drains only decoded input. */
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    lineRef(carrier);
    ts->output->carrier_payload(a->tunnel, carrier, packet);
    lineUnref(carrier);
}

static void associationPayload(void *user, sbuf_t *payload)
{
    gns_association_t *a           = user;
    line_t            *application = a->application;
    if (application == NULL)
    {
        /* An earlier delivery from this staged batch can finish the application. */
        bufferpoolReuseBuffer(a->pool, payload);
        return;
    }
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    lineRef(application);
    ts->output->application_payload(a->tunnel, application, payload);
    lineUnref(application);
}

static void associationPressure(void *user, bool paused)
{
    gns_association_t *a = user;
    /* The producer stays paused while either reason holds. The carrier's pause is already in force. */
    assert(a->application != NULL); /* A live application admitted the writes that changed the send hold. */
    if (a->carrier_write_paused)
    {
        return;
    }
    const gns_endpoint_tstate_t *ts = tunnelGetState(a->tunnel);
    endpointSignal(a->tunnel, a->application, paused ? ts->output->application_pause : ts->output->application_resume);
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
    gns_endpoint_lstate_t *service_ls = lineGetState(service, t);
    *service_ls                       = (gns_endpoint_lstate_t) {.association = a, .role = kGnsApplicationLine};
    /* Take the earlier carrier Est before publishing the service. Any first Est during Init or Pause is
     * forwarded by its handler, without becoming pending here. */
    const bool pending_est   = a->carrier_established;
    a->pending_service_pause = a->carrier_write_paused;
    a->application           = service;

    /* Detaching this owned service destroys it before either callback returns. */
    gns_session_t *session = a->session;
    gnsSessionRetain(session);
    lineRef(service);
    ts->output->init_owned(t, service);
    const bool pending_pause = a->pending_service_pause;
    a->pending_service_pause = false;
    bool service_alive       = lineIsAlive(service);
    if (service_alive && pending_pause)
    {
        /* No carrier pressure update superseded this Pause during Init. */
        ts->output->application_pause(t, service);
        service_alive = lineIsAlive(service);
    }
    if (service_alive && pending_est)
    {
        ts->output->application_est(t, service);
    }
    lineUnref(service);
    gnsSessionRelease(session);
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

static void associationFinishCarrier(gns_association_t *a, bool notify_neighbor)
{
    line_t *carrier = a->carrier;
    if (carrier == NULL)
    {
        return;
    }
    tunnel_t                    *t     = a->tunnel;
    const gns_endpoint_tstate_t *ts    = tunnelGetState(t);
    const bool                   owned = ts->role == kGnsClientEndpoint;
    a->carrier                         = NULL;
    endpointLinestateDestroy(lineGetState(carrier, t));
    if (notify_neighbor)
    {
        ts->output->carrier_finish(t, carrier);
    }
    if (owned)
    {
        lineDestroy(carrier);
    }
    else
    {
        lineUnref(carrier); /* the physical reference taken at Init */
    }
}

static void associationTerminal(void *user, gns_session_result_t result)
{
    gns_association_t     *a           = user;
    tunnel_t              *t           = a->tunnel;
    gns_endpoint_tstate_t *ts          = tunnelGetState(t);
    const gns_output_t    *output      = ts->output;
    const bool             client      = ts->role == kGnsClientEndpoint;
    line_t                *application = a->application;
    gns_session_t         *session     = a->session;

    if (result != kGnsSessionClosed && result != kGnsSessionPeerClosed && result != kGnsSessionAborted)
    {
        LOGD("Gns%s: session ended (result %d)", client ? "Client" : "Server", (int) result);
    }

    /* Retire the inventory entry and the application link before any callout. The carrier keeps resolving this
     * terminal context, where session is NULL, until its own cleanup below. */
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
    a->session        = NULL;
    a->application    = NULL;

    if (application != NULL)
    {
        lineRef(application);
        endpointLinestateDestroy(lineGetState(application, t));
        /* An owned service enters Init before any callout after publication. */
        output->application_finish(t, application);
        if (! client)
        {
            lineDestroy(application);
        }
        lineUnref(application);
    }

    associationFinishCarrier(a, true);
    gnsSessionRelease(session);
}

static void associationDestroyUser(void *user)
{
    memoryFree(user);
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
    a->pool                           = getWorkerBufferPool(wid);
    const gns_session_config_t config = {
        .settings       = ts->settings,
        .client         = ts->role == kGnsClientEndpoint,
        .wid            = wid,
        .pool           = a->pool,
        .loop           = getWorkerLoop(wid),
        .port_admission = &ts->port_admission,
    };
    const gns_session_callbacks_t callbacks = {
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
    gns_endpoint_worker_t *worker = &ts->workers[wid];
    a->next                       = worker->associations;
    if (a->next != NULL)
    {
        a->next->prev = a;
    }
    worker->associations = a;
    return a;
}

static bool clientAdmit(tunnel_t *t, line_t *application)
{
    gns_endpoint_tstate_t *ts  = tunnelGetState(t);
    const wid_t            wid = lineGetWID(application);
    assert(lineIsOnCurrentWorker(application) && wid < ts->workers_count);
    gns_endpoint_lstate_t *application_ls = lineGetState(application, t);
    endpointLinestateDestroy(application_ls);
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
        lineDestroy(carrier);
        return false;
    }
    *application_ls                   = (gns_endpoint_lstate_t) {.association = a, .role = kGnsApplicationLine};
    gns_endpoint_lstate_t *carrier_ls = lineGetState(carrier, t);
    *carrier_ls                       = (gns_endpoint_lstate_t) {.association = a, .role = kGnsCarrierLine};

    gns_session_t *session = a->session;
    gnsSessionRetain(session);
    /* A Resume inside Init updates the hold, but cannot start the handshake. Only a live return can
     * start it or leave it pending. Terminal cleanup always destroys this owned carrier. */
    if (lineCallWithRef(carrier, ts->output->init_owned, t))
    {
        a->client_start_pending = a->carrier_write_paused;
        if (! a->client_start_pending)
        {
            gnsSessionStart(session);
        }
    }
    gnsSessionRelease(session);
    /* Published. Reentry may already have closed the borrowed application. */
    return true;
}

void gnsEndpointClientInit(tunnel_t *t, line_t *application)
{
    if (! clientAdmit(t, application))
    {
        const gns_endpoint_tstate_t *ts = tunnelGetState(t);
        ts->output->application_finish(t, application);
    }
}

void gnsEndpointServerInit(tunnel_t *t, line_t *carrier)
{
    /* The incoming normal line belongs to the UDP source. The service line waits for the native handshake. */
    gns_endpoint_tstate_t *ts  = tunnelGetState(t);
    const wid_t            wid = lineGetWID(carrier);
    assert(lineIsOnCurrentWorker(carrier) && wid < ts->workers_count);
    gns_endpoint_lstate_t *ls = lineGetState(carrier, t);
    endpointLinestateDestroy(ls);
    address_context_t *destination = lineGetDestinationAddressContext(carrier);
    if (! endpointAdmissionOpen(ts, wid))
    {
        ts->output->carrier_finish(t, carrier);
        return;
    }
    if (addresscontextSelectTransport(destination, kAddressContextTransportUdp) == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportUdp);
        ts->output->carrier_finish(t, carrier);
        return;
    }
    addresscontextSetTransportOffer(destination, kAddressContextTransportUdp);
    gns_association_t *a = associationCreate(t, wid, NULL, carrier);
    if (a == NULL)
    {
        ts->output->carrier_finish(t, carrier);
        return;
    }
    lineRef(carrier); /* physical reference only; the UDP owner destroys the line */
    *ls = (gns_endpoint_lstate_t) {.association = a, .role = kGnsCarrierLine};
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
    if (ls->association->session == NULL)
    {
        /* The application Finish callback may reach the still-linked carrier during terminal cleanup. */
        lineReuseBuffer(line, buf);
        return;
    }
    gnsSessionInput(ls->association->session, buf);
}

void gnsEndpointApplicationEst(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    assert(ts->role == kGnsServerEndpoint && ts->output->carrier_est != NULL);
    if (a->carrier != NULL && ! a->application_established)
    {
        a->application_established = true;
        endpointSignal(t, a->carrier, ts->output->carrier_est);
    }
}

void gnsEndpointCarrierEst(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    /* Transport readiness, not protocol readiness. A server remembers it for a service that does not exist yet. */
    if (a->carrier_established)
    {
        return;
    }
    a->carrier_established = true;
    if (a->application != NULL)
    {
        endpointSignal(t, a->application, ts->output->application_est);
    }
}

void gnsEndpointSetApplicationPaused(tunnel_t *t, line_t *line, bool paused)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    /* The stream's consumer is full or ready again: stop or restart datagram ingress at the UDP adapter. */
    if (a->carrier != NULL)
    {
        a->application_write_paused = paused;
        endpointSignal(t, a->carrier, paused ? ts->output->carrier_pause : ts->output->carrier_resume);
    }
}

void gnsEndpointSetCarrierPaused(tunnel_t *t, line_t *line, bool paused)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t           *a       = ls->association;
    const gns_endpoint_tstate_t *ts      = tunnelGetState(t);
    gns_session_t               *session = a->session;
    if (session == NULL)
    {
        return; /* A terminal application Finish can reenter on the still-linked carrier. */
    }
    /* Publish the reason and supersede any pending replay before calling out. The producer hears this signal
     * only while the session's own hold is clear. */
    a->carrier_write_paused  = paused;
    a->pending_service_pause = false;
    gnsSessionRetain(session);
    if (a->application != NULL && ! gnsSessionIsPressured(session))
    {
        endpointSignal(t, a->application, paused ? ts->output->application_pause : ts->output->application_resume);
    }
    /* A nested callback can pause or finish the carrier again. A detached application may still
     * have queued bytes to drain, so only the retained association's current carrier matters. */
    if (a->client_start_pending && a->carrier != NULL && ! a->carrier_write_paused)
    {
        a->client_start_pending = false;
        gnsSessionStart(session);
    }
    gnsSessionRelease(session);
}

void gnsEndpointApplicationFinish(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsApplicationLine && ls->association != NULL);
    gns_association_t     *a       = ls->association;
    gns_endpoint_tstate_t *ts      = tunnelGetState(t);
    gns_session_t         *session = a->session;
    gnsSessionRetain(session);
    /* Clear both directions first. No later payload or pressure notice targets this application. */
    const bool release_read_hold = a->application_write_paused;
    a->application               = NULL;
    a->application_write_paused  = false;
    endpointLinestateDestroy(ls);
    if (ts->role == kGnsServerEndpoint)
    {
        /* This node created the service line. It is dead before this handler returns. */
        lineDestroy(line);
    }
    if (a->carrier == NULL || ! endpointAdmissionOpen(ts, a->wid))
    {
        gnsSessionAbort(session, kGnsSessionAborted);
    }
    else
    {
        gnsSessionAppFinish(session);
        /* A detached application cannot release its hold. Reopen carrier ingress for the remaining ACKs. */
        if (release_read_hold && a->carrier != NULL && endpointAdmissionOpen(ts, a->wid))
        {
            endpointSignal(t, a->carrier, ts->output->carrier_resume);
        }
    }
    gnsSessionRelease(session);
}

void gnsEndpointCarrierFinish(tunnel_t *t, line_t *line)
{
    gns_endpoint_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kGnsCarrierLine && ls->association != NULL);
    gns_association_t           *a  = ls->association;
    const gns_endpoint_tstate_t *ts = tunnelGetState(t);
    /* Retire the exact carrier before handing any decoded data to its independent application. */
    associationFinishCarrier(a, false);
    if (a->session != NULL)
    {
        if (endpointAdmissionOpen(ts, a->wid))
        {
            gnsSessionCarrierFinish(a->session);
        }
        else
        {
            gnsSessionAbort(a->session, kGnsSessionAborted);
        }
    }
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
    /* Shutdown does not wait for graceful deadlines. Each abort removes its entry and destroys the owned line. */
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
    t->onQuiesceRequest = endpointOnQuiesceRequest;
    t->onWorkerQuiesce  = endpointOnWorkerQuiesce;
    t->onQuiesceWait    = endpointOnQuiesceWait;
    t->onWorkerStop     = endpointOnWorkerStop;
    t->onDestroy        = endpointOnDestroy;
    return t;
}
