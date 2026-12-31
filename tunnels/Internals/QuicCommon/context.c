#include "runtime.h"
#include "tunnel_startup.h"

#include "loggers/network_logger.h"
#include "tunnel_flow_advanced.h"

quic_context_t *quicGetContext(tunnel_t *t, line_t *l)
{
    assert(lineIsAlive(l) && lineIsOnCurrentWorker(l));
    quic_lstate_t *state = lineGetState(l, t);
    return state->context;
}

static void quicFree(quic_context_t *context)
{
    assert(! context->attached && ! context->driving && context->slot_refs == 0);
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    assert(state->workers[context->wid].contexts != 0);
    --state->workers[context->wid].contexts;
    assert(context->application_line == NULL && context->carrier_line == NULL);
    ww_quic_engine_destroy(context->engine);
    memoryFree(context);
}

bool quicEnter(quic_context_t *context)
{
    if (context->driving)
        return false;
    assert(context->attached);
    context->driving = true;
    return true;
}

void quicLeave(quic_context_t *context)
{
    assert(context->driving);
    context->driving = false;
    if (! context->attached && context->slot_refs == 0)
        quicFree(context);
}

void quicRetire(quic_context_t *context, bool fail_stream)
{
    assert(context->attached && context->driving);
    context->attached = false;
    quicCancelWakeups(context);
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (context->previous != NULL)
        context->previous->next = context->next;
    else
        state->workers[context->wid].sessions = context->next;
    if (context->next != NULL)
        context->next->previous = context->previous;
    context->previous = context->next = NULL;
    quicReleaseActiveApplication(context);
    bufferqueueDestroy(&context->application);
    bufferqueueDestroy(&context->input);
    bufferbudgetAssertEmpty(&context->application_budget);
    bufferbudgetAssertEmpty(&context->input_budget);
    // A terminal callback may retire the other slot synchronously.
    // Revoke both links before notifying either side.
    line_t *application       = context->application_line;
    line_t *carrier           = context->carrier_line;
    context->application_line = context->carrier_line = NULL;
    if (carrier)
        lineRef(carrier);
    if (application)
    {
        if (fail_stream)
            tunnelFailLine(context->tunnel, application);
        else
            sessionCloseDetachedApplication(context->tunnel, application, state->upstream == kSessionCarrier);
    }
    if (carrier)
    {
        if (tunnelFinishIsDeferred(context->tunnel, carrier))
            tunnelCompleteFinish(context->tunnel, carrier);
        else if (lineCanStartWork(carrier, context->tunnel))
            tunnelCloseFrom(context->tunnel, carrier);
        lineUnref(carrier);
    }
}

/* Each exact slot retains its context through ordered cleanup, even
 * after protocol detachment or cancellation of a companion Init. */
void quicSlotDestroy(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    quic_lstate_t  *state   = lineGetState(line, t);
    quic_context_t *context = state->context;
    if (! context)
        return; // Local admission failed before publication.
    lineZeroState(state, sizeof(*state));
    if (context->application_line == line || context->carrier_line == line)
    {
        assert(reason == kLineCleanupAbort);
        if (context->application_line == line)
            context->application_line = NULL;
        else
            context->carrier_line = NULL;
        bool entered = quicEnter(context);
        quicRetire(context, true);
        if (entered)
            quicLeave(context);
    }
    discard reason;
    assert(context->slot_refs != 0);
    --context->slot_refs;
    if (! context->attached && ! context->driving && ! context->slot_refs)
        quicFree(context);
}

void quicFail(quic_context_t *context, const char *reason)
{
    assert(context->attached && context->driving);
    quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (strcmp(reason, WW_QUIC_CLOSE_FINISHED) == 0)
        LOGD("%s: association finished", tunnelGetNode(context->tunnel)->type);
    else
    {
        const buffer_budget_cost_t application = bufferbudgetGetUsage(&context->application_budget);
        const buffer_budget_cost_t input       = bufferbudgetGetUsage(&context->input_budget);
        ww_quic_storage_t          storage;
        ww_quic_engine_storage(context->engine, &storage);
        LOGW("%s: closing association on worker %u: %s "
             "(application_bytes=%zu, application_entries=%zu, application_charge_bytes=%zu, "
             "send_bytes=%zu, send_entries=%zu, send_charge_bytes=%zu, carrier_queued_bytes=%zu, "
             "carrier_entries=%zu, carrier_charge_bytes=%zu, "
             "max-buffered-bytes=%u, max-buffered-buffers=%u, allocation_limit_bytes=%zu)",
             tunnelGetNode(context->tunnel)->type,
             (unsigned) context->wid,
             reason,
             application.bytes,
             quicApplicationEntries(context),
             application.charge,
             storage.send_bytes,
             storage.send_entries,
             storage.send_allocation,
             input.bytes,
             bufferqueueGetEntryCount(&context->input),
             input.charge,
             state->max_bytes,
             state->max_buffers,
             (size_t) state->max_bytes * 2);
    }
    quicRetire(context, strcmp(reason, WW_QUIC_CLOSE_FINISHED) != 0);
}

static void quicCopyContext(line_t *next, line_t *previous, const quic_tstate_t *state)
{
    lineCopyContext(next, previous);
    if (lineIsFallback(previous))
    {
        lineMarkFallback(next);
        if (lineHasPeerWriteShutdown(previous))
            lineMarkPeerWriteShutdown(next);
    }
    if (linePrefersOrdinaryReadUpstream(previous))
        linePreferOrdinaryReadUpstream(next);
    if (linePrefersOrdinaryReadDownstream(previous))
        linePreferOrdinaryReadDownstream(next);
    address_context_t *destination = lineGetDestinationAddressContext(next);
    if (state->upstream == kSessionCarrier)
    {
        addresscontextSetDestinationPinned(destination, false);
        addresscontextSetResolverDns(destination, false);
    }
    const uint8_t protocol = state->upstream == kSessionCarrier ? IP_PROTO_UDP : IP_PROTO_TCP;
    addresscontextSetOnlyProtocol(lineGetSourceAddressContext(next), protocol);
    addresscontextSetOnlyProtocol(destination, protocol);
}

static line_t *quicCreateCompanion(quic_context_t *context, line_t *source)
{
    tunnel_t *t    = context->tunnel;
    line_t   *line = lineCreateForTunnel(t, context->wid);
    quicCopyContext(line, source, tunnelGetState(t));
    ((quic_lstate_t *) lineGetState(line, t))->context = context;
    ++context->slot_refs;
    return line;
}

bool quicCarrierPaused(quic_context_t *context)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    return sessionOutputLevel(context->tunnel, context->carrier_line, state->upstream == kSessionCarrier);
}

void quicPromoteService(quic_context_t *context)
{
    tunnel_t      *t     = context->tunnel;
    quic_tstate_t *state = tunnelGetState(t);
    assert(state->upstream == kSessionApplication && ! context->application_line && context->carrier_line);
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicRetire(context, true);
        return;
    }
    context->application_line = quicCreateCompanion(context, context->carrier_line);
    // The backend can start producing in Init. Publish the shared carrier
    // level before the new edge attaches, including for synchronous Init.
    if (quicCarrierPaused(context))
        tunnelHoldPressure(t, context->application_line, false);
    tunnelNextUpstreamInit(t, context->application_line);
}

static quic_context_t *quicBeginLineInit(tunnel_t *t, line_t *l)
{
    assert(lineIsOnCurrentWorker(l));
    quic_lstate_t *line_state = lineGetState(l, t);
    lineZeroState(line_state, sizeof(*line_state));
    quic_tstate_t *state = tunnelGetState(t);
    quic_worker_t *worker = &state->workers[lineGetWID(l)];
    if (worker->quiescing || atomicLoadRelaxed(&state->stopping))
        return NULL;
    const uint8_t transport =
        state->upstream == kSessionCarrier ? kAddressContextTransportTcp : kAddressContextTransportUdp;
    if (tunnelSelectAndPublishTransport(t, l, transport) == 0)
        return NULL;

    quic_context_t *context = memoryCalloc(1, sizeof(*context));
    context->tunnel         = t;
    context->wid            = lineGetWID(l);
    context->pool           = lineGetBufferPool(l);
    context->engine         = ww_quic_engine_create(state->config);
    context->attached       = true;
    line_state->context     = context;
    context->slot_refs      = 1;
    if (state->upstream == kSessionCarrier)
    {
        context->application_line = l;
        context->carrier_line     = quicCreateCompanion(context, l);
    }
    else
        context->carrier_line = l;
    buffer_budget_cost_t limits = {.bytes = state->max_bytes, .charge = (size_t) state->max_bytes * 2};
    bufferbudgetInit(&context->application_budget, limits);
    bufferbudgetInit(&context->input_budget, limits);
    bufferqueueInitEmpty(&context->application);
    bufferqueueInitEmpty(&context->input);
    bufferqueueAttachBudget(&context->application, &context->application_budget);
    bufferqueueAttachBudget(&context->input, &context->input_budget);
    ++worker->contexts;
    context->next = worker->sessions;
    if (context->next != NULL)
        context->next->previous = context;
    worker->sessions = context;
    if (state->verbose)
        LOGD("%s: initializing split association on worker %u with datagram carrier",
             tunnelGetNode(context->tunnel)->type,
             (unsigned) context->wid);
    bool entered = quicEnter(context);
    assert(entered);
    discard entered;
    /* Submit Init only after publication. Both startup and input can queue behind it. */
    return context;
}

void quicStartLine(tunnel_t *t, line_t *line)
{
    quic_context_t *context = quicBeginLineInit(t, line);
    if (! context)
    {
        tunnelCloseFrom(t, line);
        return;
    }
    const quic_tstate_t *state = tunnelGetState(t);
    if (state->upstream == kSessionCarrier)
    {
        tunnelNextUpstreamInit(t, context->carrier_line);
        if (quicCarrierPaused(context))
            tunnelHoldPressure(t, context->application_line, true);
    }
    quicPump(context);
    quicLeave(context);
}

void quicStartDrainDeadline(quic_context_t *context, uint64_t elapsed_ms)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    // A peer FIN can reach the engine before an earlier application Finish
    // clears the send gate. Its elapsed WW wait can only shorten the deadline.
    const uint64_t left = elapsed_ms < state->close_drain_timeout_ms ? state->close_drain_timeout_ms - elapsed_ms : 0;
    const uint64_t deadline = ww_quic_now_us() + left * 1000;
    if (! context->drain_deadline_us || deadline < context->drain_deadline_us)
        context->drain_deadline_us = deadline;
}

static bool quicDrainApplication(quic_context_t *context, bool peer_finish)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    context->draining          = true;
    line_t *application        = context->application_line;
    if (application)
    {
        quicCancelProgress(context);
        // A stream FIN still permits ACKs and the remainder of our upload.
        // Keep the application until its gate drains.
        if (! peer_finish)
            context->application_line = NULL;
        else if (ww_quic_engine_closing(context->engine) ||
                 ! tunnelReceiverPayloadPending(context->tunnel, application, state->upstream == kSessionCarrier))
        {
            context->application_line = NULL;
            sessionCloseDetachedApplication(context->tunnel, application, state->upstream == kSessionCarrier);
        }
    }
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicRetire(context, false);
        return false;
    }

    return true;
}

void quicPeerFinish(quic_context_t *context)
{
    assert(context->attached && context->driving);
    quicStartDrainDeadline(context, 0);
    discard quicDrainApplication(context, true);
}

static void startFinishDeadline(quic_context_t *context, line_t *line)
{
    const uint64_t submitted = tunnelFinishTimeMS(context->tunnel, line);
    const uint64_t now       = getHRTimeUs() / 1000U;
    quicStartDrainDeadline(context, now >= submitted ? now - submitted : 0);
}

void quicFinishApplication(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->application_line != l)
        return;
    bool entered = quicEnter(context);
    if (tunnelFinishIsDeferred(t, context->carrier_line))
    {
        context->application_line = NULL;
        quicRetire(context, false);
    }
    else
    {
        startFinishDeadline(context, l);
        if (quicDrainApplication(context, false) && entered)
            quicPump(context);
    }
    if (entered)
        quicLeave(context);
}

void quicFinishCarrier(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->carrier_line != l)
        return;
    const bool           entered     = quicEnter(context);
    const quic_tstate_t *state       = tunnelGetState(t);
    line_t              *application = context->application_line;
    const bool           unread      = ww_quic_engine_receive_pending(context->engine) ||
                        (bufferqueueGetEntryCount(&context->input) && ww_quic_engine_ready(context->engine) &&
                         ! ww_quic_engine_peer_finished(context->engine));
    if (! unread || ! application || ! lineCanStartWork(application, t) ||
        tunnelStreamReaderGone(t, application, state->upstream == kSessionApplication))
    {
        context->carrier_line = NULL;
        quicRetire(context, false);
    }
    else
    {
        // The carrier slot now owns only its admitted input and the decoded
        // suffix. Keep the application slot live for ordered handoffs.
        tunnelDeferFinish(t, l);
        quicCancelWakeups(context);
        context->draining = true;
        startFinishDeadline(context, l);
        tunnelDiscardInput(t, application, state->upstream == kSessionCarrier);
        tunnelHoldInput(t, application, state->upstream == kSessionCarrier);
        // The application may close behind its earlier parked write.
        // Start on a carrier-owned turn with both cancellation paths armed.
        if (! tunnelNotifyReaderGone(t, application, state->upstream == kSessionApplication, false) ||
            ! tunnelRequestTurn(t, l, state->upstream == kSessionApplication, true))
            quicRetire(context, true);
    }
    if (entered)
        quicLeave(context);
}

void quicRelayEst(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    const quic_tstate_t *state = tunnelGetState(t);
    if (! context->attached ||
        (state->upstream == kSessionCarrier ? context->carrier_line : context->application_line) != l)
        return;
    line_t *target = state->upstream == kSessionCarrier ? context->application_line : context->carrier_line;
    if (target != NULL)
        tunnelPrevDownstreamEst(t, target);
}

static void checkPressure(quic_context_t *context, line_t *line)
{
    tunnel_t            *t       = context->tunnel;
    line_t              *carrier = context->carrier_line;
    line_t              *app     = context->application_line;
    const quic_tstate_t *state   = tunnelGetState(t);
    const bool           up      = state->upstream == kSessionCarrier;
    if (line == carrier && tunnelNotified(t, line, up, kNotifyPressure))
    {
        if (quicCarrierPaused(context))
        {
            if (! tunnelInputHeld(t, app, up))
                tunnelHoldPressure(t, app, up);
        }
        else if (! context->pressure)
            quicResumeApplication(context);
    }
    const unsigned settled = kNotifyTurn | kNotifyDelivery | kNotifyIdle;
    if (context->release_pressure && tunnelNotified(t, line, up, settled) &&
        sessionDeliverySettled(t, app, carrier, up))
    {
        context->release_pressure = false;
        quicReleaseApplicationPressure(context);
    }
}

void quicProtocolProgress(tunnel_t *t, line_t *line)
{
    quic_context_t *context = quicGetContext(t, line);
    if (! context->attached)
        return;
    const quic_tstate_t *state   = tunnelGetState(t);
    const bool           up      = state->upstream == kSessionCarrier;
    line_t              *carrier = context->carrier_line;
    line_t              *app     = context->application_line;
    if (tunnelFinishIsDeferred(t, carrier))
    {
        // Only a carrier drain turn may advance the receive cursor.
        if (line == carrier)
            quicWake(context);
        else if (! tunnelRequestTurn(t, carrier, ! up, true))
            tunnelFailLine(t, carrier);
        return;
    }
    if (! sessionAdmitDrive(t, carrier, app))
        return;
    if (app && ! context->draining)
        checkPressure(context, line);
    if ((line == app && tunnelNotified(t, line, ! up, kNotifyPressure | kNotifyDelivery | kNotifyReaderGone)) ||
        (line == carrier && tunnelNotified(t, line, up, kNotifyDelivery)))
        quicWake(context);
}

void quicCloseAdmission(tunnel_t *t)
{
    quic_tstate_t *state = tunnelGetState(t);
    atomicStoreRelaxed(&state->stopping, true);
}
void quicQuiesceWorker(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    quic_tstate_t *state = tunnelGetState(t);
    state->workers[wid].quiescing = true;
    for (quic_context_t *session = state->workers[wid].sessions; session != NULL; session = session->next)
    {
        assert(! session->driving);
        quicCancelWakeups(session);
    }
}
void quicStopWorker(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    quic_tstate_t *state = tunnelGetState(t);
    state->workers[wid].quiescing = true;
    while (state->workers[wid].sessions != NULL)
    {
        quic_context_t *context = state->workers[wid].sessions;
        bool            entered = quicEnter(context);
        assert(entered);
        discard entered;
        quicRetire(context, false);
        quicLeave(context);
    }
}
void quicDestroyState(tunnel_t *t)
{
    quic_tstate_t *state = tunnelGetState(t);
    for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
    {
        if (state->workers[wid].sessions != NULL || state->workers[wid].contexts != 0)
        {
            LOGF("QUIC: destroying tunnel with sessions still attached");
            abortProgramNow(1);
        }
    }
    memoryFree(state->workers);
    ww_quic_config_destroy(state->config);
}
