#include "runtime.h"

#include "loggers/network_logger.h"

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
            sessionCloseDetachedApplication(context->tunnel, application, state->client);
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
        LOGD("%s: association finished", state->client ? "QuicClient" : "QuicServer");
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
             state->client ? "QuicClient" : "QuicServer",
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
    if (state->client)
    {
        addresscontextSetDestinationPinned(destination, false);
        addresscontextSetResolverDns(destination, false);
    }
    const uint8_t protocol = state->client ? IP_PROTO_UDP : IP_PROTO_TCP;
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

void quicPromoteService(quic_context_t *context)
{
    tunnel_t      *t     = context->tunnel;
    quic_tstate_t *state = tunnelGetState(t);
    assert(! state->client && ! context->application_line && context->carrier_line);
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicRetire(context, true);
        return;
    }
    context->application_line = quicCreateCompanion(context, context->carrier_line);
    tunnelNextUpstreamInit(t, context->application_line);
    if (context->application_line && context->carrier_paused)
        quicForwardApplicationFlow(context, true);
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
    address_context_t *destination = lineGetDestinationAddressContext(l);
    const uint8_t      transport   = state->client ? kAddressContextTransportTcp : kAddressContextTransportUdp;
    if (addresscontextSelectTransport(destination, transport) == 0)
    {
        tunnelLogTransportRefusal(t, destination, transport);
        return NULL;
    }
    addresscontextSetTransportOffer(destination, transport);

    quic_context_t *context = memoryCalloc(1, sizeof(*context));
    context->tunnel         = t;
    context->wid            = lineGetWID(l);
    context->pool           = lineGetBufferPool(l);
    context->engine         = ww_quic_engine_create(state->config);
    context->attached       = true;
    line_state->context     = context;
    context->slot_refs      = 1;
    if (state->client)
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
             state->client ? "QuicClient" : "QuicServer",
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
    if (state->client)
        tunnelNextUpstreamInit(t, context->carrier_line);
    quicPump(context);
    quicLeave(context);
}

static void quicForwardCarrierFlow(quic_context_t *context, bool paused)
{
    line_t *carrier = context->carrier_line;
    assert(context->attached && carrier != NULL && lineIsAlive(carrier));
    tunnel_t            *t      = context->tunnel;
    const quic_tstate_t *state  = tunnelGetState(t);
    LineTaskFnNoBuf      signal = state->client ? (paused ? tunnelNextUpstreamPause : tunnelNextUpstreamResume)
                                                : (paused ? tunnelPrevDownstreamPause : tunnelPrevDownstreamResume);
    signal(t, carrier);
}

static void releaseCarrierHold(quic_context_t *context)
{
    if (! context->application_paused_carrier)
        return;
    context->application_paused_carrier = false;
    if (! ww_quic_engine_closed(context->engine) && ! ww_quic_engine_closing(context->engine))
        quicForwardCarrierFlow(context, false);
}

static void readerGone(void *userdata)
{
    quic_context_t *context = userdata;
    if (! tunnelDispatchAdmitCallback(context->carrier_line, context->tunnel))
        return;
    // Drop the dependency on the reader, leaving its earlier writes in WW.
    // A parked carrier datagram still needs its own delivery wake.
    tunnelCancelFeedback(&context->resume_carrier);
    releaseCarrierHold(context);
    if (context->output_ready.line == context->application_line)
    {
        tunnelCancelFeedback(&context->output_ready);
        quicWake(context);
    }
}

void quicUpdateReaderWait(quic_context_t *context)
{
    line_t *application = context->application_line;
    // Both waits can overlap. Keep one wake until the last dependency clears.
    const bool needed =
        application && (context->application_paused_carrier || context->output_ready.line == application);
    if (needed == tunnelFeedbackPending(&context->reader_gone))
        return;
    if (! needed)
    {
        tunnelCancelFeedback(&context->reader_gone);
        return;
    }
    const quic_tstate_t *state   = tunnelGetState(context->tunnel);
    const bool           waiting = tunnelDecide(context->tunnel,
                                      application,
                                      ! state->client,
                                      kTunnelDecisionStreamReaderGone,
                                      false,
                                      &context->reader_gone,
                                      readerGone,
                                      context);
    discard              waiting; // Retirement, Abort or quiescence owns a refused wake.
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
        tunnelCancelFeedback(&context->release_pressure);
        tunnelCancelFeedback(&context->resume_carrier);
        tunnelCancelFeedback(&context->output_ready);
        tunnelCancelFeedback(&context->reader_gone);
        // A stream FIN still permits ACKs and the remainder of our upload.
        // Release carrier reads now, keeping the application until its gate drains.
        if (! peer_finish)
            context->application_line = NULL;
        else if (ww_quic_engine_closing(context->engine) ||
                 ! tunnelReceiverPayloadPending(context->tunnel, application, state->client))
        {
            context->application_line = NULL;
            sessionCloseDetachedApplication(context->tunnel, application, state->client);
        }
    }
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicRetire(context, false);
        return false;
    }

    releaseCarrierHold(context);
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
    ww_quic_storage_t storage;
    ww_quic_engine_storage(context->engine, &storage);
    const bool unread = storage.plaintext_bytes ||
                        (bufferqueueGetEntryCount(&context->input) && ww_quic_engine_ready(context->engine) &&
                         ! ww_quic_engine_peer_finished(context->engine));
    if (! unread || ! application || ! lineCanStartWork(application, t) ||
        tunnelStreamReaderGone(t, application, ! state->client))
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
        tunnelDiscardInput(t, application, state->client);
        sessionGateProducer(t, application, state->client, true);
        if (! context->pressure && ! context->carrier_paused)
            quicForwardApplicationFlow(context, true);
        // The application may close behind its earlier parked write.
        // Start on a carrier-owned turn with both cancellation paths armed.
        if (! tunnelDecide(t,
                           application,
                           ! state->client,
                           kTunnelDecisionStreamReaderGone,
                           false,
                           &context->reader_gone,
                           quicWake,
                           context) ||
            ! tunnelDecide(
                t, l, ! state->client, kTunnelDecisionReady, true, &context->output_ready, quicWake, context))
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
    if (! context->attached || (state->client ? context->carrier_line : context->application_line) != l)
        return;
    line_t              *target = state->client ? context->application_line : context->carrier_line;
    if (target != NULL)
        tunnelPrevDownstreamEst(t, target);
}

static void resumeCarrier(void *userdata)
{
    quic_context_t *context             = userdata;
    const quic_tstate_t *state               = tunnelGetState(context->tunnel);
    if (! sessionCanResumeCarrier(context->tunnel, context->carrier_line, context->application_line, state->client))
        return;
    context->application_paused_carrier = false;
    quicUpdateReaderWait(context);
    quicForwardCarrierFlow(context, false);
}

void quicSetApplicationPaused(tunnel_t *t, line_t *l, bool paused)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->draining || context->application_line != l)
        return;
    // The reader wake or application Finish releases the hold exactly once,
    // even if WW withdraws Pause after the wake has already run.
    const quic_tstate_t *state = tunnelGetState(t);
    if (tunnelStreamReaderGone(t, l, ! state->client))
        return;
    if (paused)
    {
        tunnelCancelFeedback(&context->resume_carrier);
        context->application_paused_carrier = true;
        quicUpdateReaderWait(context);
        quicForwardCarrierFlow(context, true);
        return;
    }
    const bool waiting = tunnelAfterLinkedPayload(
        context->carrier_line, l, ! state->client, &context->resume_carrier, resumeCarrier, context);
    discard waiting;
}

/* The carrier's flow signals reach the application only while QUIC's own backlog does not hold it. A
 * Resume under that pressure would let the next reads pass the hard budget and close the association. */
void quicSetCarrierPaused(tunnel_t *t, line_t *l, bool paused)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->carrier_line != l)
        return;
    context->carrier_paused = paused;
    if (! context->application_line || context->draining)
        return;
    if (! context->pressure)
    {
        if (paused)
            quicForwardApplicationFlow(context, true);
        else
            quicResumeApplication(context);
    }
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
