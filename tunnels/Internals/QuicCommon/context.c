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

typedef enum quic_finish_action
{
    kQuicFinishReceived,
    kQuicSendFinish
} quic_finish_action_t;

/* Each slot retains its context until cleanup, including work submitted
 * before a deferred close. A received Finish can take that cleanup first. */
static void quicSlotDestroy(tunnel_t *t, line_t *line)
{
    quic_lstate_t  *state   = lineGetState(line, t);
    quic_context_t *context = state->context;
    if (context->application_line == line)
        context->application_line = NULL;
    if (context->carrier_line == line)
        context->carrier_line = NULL;
    lineZeroState(state, sizeof(*state));
    assert(context->slot_refs != 0);
    --context->slot_refs;
    if (! context->attached && ! context->driving && context->slot_refs == 0)
        quicFree(context);
}

static void quicDetachSide(quic_context_t *context, quic_side_t side, quic_finish_action_t action)
{
    line_t **slot = side == kQuicApplication ? &context->application_line : &context->carrier_line;
    line_t  *line = *slot;
    if (line == NULL)
        return;
    tunnelCancelFeedback(&context->release_pressure);
    tunnelCancelFeedback(&context->resume_carrier);
    tunnelCancelFeedback(&context->output_ready);
    *slot = NULL;
    if (action == kQuicSendFinish)
        tunnelCloseFrom(context->tunnel, line, quicSlotDestroy);
    else
        quicSlotDestroy(context->tunnel, line);
}

void quicRetire(quic_context_t *context)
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
    /* Next before prev. Earlier work can reach a pending slot, but the
     * detached context cannot admit input, timers or further protocol work. */
    const quic_side_t next = state->client ? kQuicCarrier : kQuicApplication;
    const quic_side_t prev = state->client ? kQuicApplication : kQuicCarrier;
    quicDetachSide(context, next, kQuicSendFinish);
    quicDetachSide(context, prev, kQuicSendFinish);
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
    quicRetire(context);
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

quic_context_t *quicBeginLineInit(tunnel_t *t, line_t *l)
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
    line_t *next            = lineCreateForTunnel(t, context->wid);
    quicCopyContext(next, l, state);
    context->application_line                          = state->client ? l : next;
    context->carrier_line                              = state->client ? next : l;
    ((quic_lstate_t *) lineGetState(next, t))->context = context;
    line_state->context                                = context;
    buffer_budget_cost_t limits = {.bytes = state->max_bytes, .charge = (size_t) state->max_bytes * 2};
    bufferbudgetInit(&context->application_budget, limits);
    bufferbudgetInit(&context->input_budget, limits);
    bufferqueueInitEmpty(&context->application);
    bufferqueueInitEmpty(&context->input);
    bufferqueueAttachBudget(&context->application, &context->application_budget);
    bufferqueueAttachBudget(&context->input, &context->input_budget);
    context->slot_refs = 2;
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

line_t *quicNextLine(quic_context_t *context)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    return state->client ? context->carrier_line : context->application_line;
}

void quicCompleteLineInit(quic_context_t *context)
{
    /* The companion's Init cannot run until the original Init returns. */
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

static bool quicDrainApplication(quic_context_t *context, quic_finish_action_t action)
{
    const quic_tstate_t *state = tunnelGetState(context->tunnel);
    if (context->drain_deadline_us == 0)
    {
        context->drain_deadline_us = ww_quic_now_us() + (uint64_t) state->close_drain_timeout_ms * 1000;
    }
    context->draining = true;
    quicDetachSide(context, kQuicApplication, action);
    if (state->workers[context->wid].quiescing || atomicLoadRelaxed(&state->stopping))
    {
        quicRetire(context);
        return false;
    }

    const bool held                     = context->application_paused_carrier;
    context->application_paused_carrier = false;
    /* Let ACKs and reciprocal FIN reach the drain. Resume feedback runs
     * after the current flow or owner-loop pump returns. */
    if (held && ! ww_quic_engine_closed(context->engine) && ! ww_quic_engine_closing(context->engine))
        quicForwardCarrierFlow(context, false);
    return true;
}

void quicPeerFinish(quic_context_t *context)
{
    assert(context->attached && context->driving);
    discard quicDrainApplication(context, kQuicSendFinish);
}

void quicFinishApplication(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->application_line != l)
    {
        quicSlotDestroy(t, l);
        return;
    }
    bool entered = quicEnter(context);
    if (quicDrainApplication(context, kQuicFinishReceived) && entered)
        quicPump(context);
    if (entered)
        quicLeave(context);
}

void quicFinishCarrier(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->carrier_line != l)
    {
        quicSlotDestroy(t, l);
        return;
    }
    bool entered = quicEnter(context);
    quicDetachSide(context, kQuicCarrier, kQuicFinishReceived);
    quicRetire(context);
    if (entered)
        quicLeave(context);
}

void quicRelayEst(tunnel_t *t, line_t *l)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || quicNextLine(context) != l)
        return;
    const quic_tstate_t *state  = tunnelGetState(t);
    line_t              *target = state->client ? context->application_line : context->carrier_line;
    if (target != NULL)
        tunnelPrevDownstreamEst(t, target);
}

static void resumeCarrier(void *userdata)
{
    quic_context_t *context             = userdata;
    context->application_paused_carrier = false;
    quicForwardCarrierFlow(context, false);
}

void quicSetApplicationPaused(tunnel_t *t, line_t *l, bool paused)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->application_line != l)
        return;
    if (paused)
    {
        tunnelCancelFeedback(&context->resume_carrier);
        context->application_paused_carrier = true;
        quicForwardCarrierFlow(context, true);
        return;
    }
    const quic_tstate_t *state   = tunnelGetState(t);
    const bool           waiting = tunnelAfterLinkedPayload(
        context->carrier_line, l, ! state->client, &context->resume_carrier, resumeCarrier, context);
    discard waiting;
}

/* The carrier's flow signals reach the application only while QUIC's own backlog does not hold it. A
 * Resume under that pressure would let the next reads pass the hard budget and close the association. */
void quicSetCarrierPaused(tunnel_t *t, line_t *l, bool paused)
{
    quic_context_t *context = quicGetContext(t, l);
    assert(context != NULL);
    if (! context->attached || context->application_line == NULL)
    {
        return;
    }
    context->carrier_paused = paused;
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
        quicRetire(context);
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
