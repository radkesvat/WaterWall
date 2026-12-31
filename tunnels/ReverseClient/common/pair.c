#include "structure.h"

#include "loggers/network_logger.h"

static void reverseclientRegisterPair(reverseclient_worker_state_t *state, reverseclient_pair_t *pair)
{
    pair->next = state->owned_pairs;
    if (pair->next != NULL)
    {
        pair->next->prev = pair;
    }
    state->owned_pairs = pair;
}

static void reverseclientUnregisterPair(reverseclient_worker_state_t *state, reverseclient_pair_t *pair)
{
    if (pair->prev != NULL)
    {
        pair->prev->next = pair->next;
    }
    else
    {
        assert(state->owned_pairs == pair);
        state->owned_pairs = pair->next;
    }
    if (pair->next != NULL)
    {
        pair->next->prev = pair->prev;
    }
}

size_t reverseclientOwnedPairCount(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t *ts    = tunnelGetState(t);
    size_t                  count = 0;
    for (reverseclient_pair_t *pair = ts->workers[wid].owned_pairs; pair != NULL; pair = pair->next)
    {
        ++count;
    }
    return count;
}

static void reverseclientDetachDeadline(reverseclient_pair_t *pair)
{
    local_idle_item_t *item = pair->idle_handle;
    pair->idle_handle       = NULL;
    if (! localidletableRemoveIdleItem(item->table, item))
    {
        LOGF("ReverseClient: failed to detach an owned pair from the idle table");
        abortProgramNow(1);
    }
}

static void reverseclientRemoveSpare(reverseclient_worker_state_t *state, reverseclient_pair_t *pair, bool healthy)
{
    if (pair->idle_handle != NULL)
    {
        reverseclientDetachDeadline(pair);
    }
    if (pair->phase == kReverseClientPairConnecting)
    {
        spareReleaseOpening(&state->refill);
    }
    else
    {
        assert(pair->phase == kReverseClientPairUnused);
        spareReleaseUnused(&state->refill);
    }

    if (healthy)
        spareResetBackoff(&state->refill);
    else if (! state->refill.retry_base_ms)
        spareAdvanceBackoff(&state->refill);
}

void reverseclientMarkActive(reverseclient_pair_t *pair)
{
    reverseclient_tstate_t *ts  = tunnelGetState(pair->t);
    const wid_t             wid = lineGetWID(pair->transport_line);
    assert(pair->idle_handle != NULL);
    reverseclientRemoveSpare(&ts->workers[wid], pair, true);
    pair->phase = kReverseClientPairActive;
    atomicIncU32Relaxed(&ts->active_pairs);
    reverseclientRefill(pair->t, wid);
}

void reverseclientCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    reverseclient_lstate_t *ls   = lineGetState(line, t);
    reverseclient_pair_t   *pair = ls->pair;
    if (reason == kLineCleanupAbort && ! pair->closing)
        reverseclientClosePair(pair, kReverseClientCloseFailed);
    reverseclientLinestateDestroy(ls);
    assert(pair->refs != 0);
    if (--pair->refs == 0)
    {
        assert(pair->closing);
        memoryFree(pair);
    }
}

static void activationExpired(close_drain_t *drain)
{
    reverseclient_pair_t *pair = container_of(drain, reverseclient_pair_t, drain);
    LOGW("ReverseClient: activation drain timed out");
    reverseclientClosePair(pair, kReverseClientCloseFailed);
}

void reverseclientClosePair(reverseclient_pair_t *pair, reverseclient_close_origin_e origin)
{
    tunnel_t *t           = pair->t;
    line_t   *transport   = pair->transport_line;
    line_t   *destination = pair->destination_line;
    line_t   *received    = origin == kReverseClientCloseTransport     ? transport
                            : origin == kReverseClientCloseDestination ? destination
                                                                       : NULL;
    if (pair->closing)
    {
        // An earlier received Finish won over a queued close.
        assert(received != NULL);
        return;
    }
    reverseclient_tstate_t       *ts         = tunnelGetState(t);
    const wid_t                   wid        = lineGetWID(destination);
    reverseclient_worker_state_t *worker     = &ts->workers[wid];
    const bool                    active     = pair->phase == kReverseClientPairActive;
    reverseclient_activation_t   *activation = &pair->activation;

    if (transport && ! pair->handshake_submitted)
        tunnelCancelUpstreamRetry(t, transport);
    if (transport)
        tunnelCancelNotify(t, transport, true, kNotifyPressure);
    tunnelCancelNotify(t, destination, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    if (origin == kReverseClientCloseTransport && ! transport->aborting && ! worker->stopping && active &&
        lineCanStartWork(destination, t) &&
        (activation->initial_payload != NULL || bufferqueueGetEntryCount(&activation->pending) != 0 ||
         (activation->dispatching && tunnelPayloadPending(destination, true))))
    {
        // The destination may still be waiting for Init. Its output
        // survives an orderly EOF on the transport.
        pair->transport_line = NULL;
        tunnelReleaseDownstreamInput(t, destination);
        closeDrainBeginAt(
            &pair->drain, NULL, activationExpired, tunnelFinishTimeMS(t, transport) + kCloseDrainTimeoutMs);
        if (! closeDrainArm(&pair->drain, getCurrentWorkerLoop()))
        {
            reverseclientClosePair(pair, kReverseClientCloseFailed);
            return;
        }
        reverseclientScheduleWake(pair);
        return;
    }

    // A withdrawn spare has no consumer for a handshake still queued at
    // the first hop. Abort it before that queued write can enter.
    const bool queued_handshake = reverseclientHandshakeQueued(pair);
    pair->closing = true;
    reverseclientUnregisterPair(worker, pair);
    if (active)
        atomicDecU32Relaxed(&ts->active_pairs);
    else
    {
        // A queued activation fragment can keep Finish parked after transport withdrawal.
        const bool healthy_expiry = origin == kReverseClientCloseExpired && pair->phase == kReverseClientPairUnused &&
                                    pair->handshake_submitted && ! queued_handshake && activation->remaining == 0 &&
                                    ! tunnelInputHasItem(t, transport, false) && tunnelCanSend(t, transport, true);
        reverseclientRemoveSpare(worker, pair, healthy_expiry);
    }
    tunnelWakeCancel(&pair->wake);
    closeDrainEnd(&pair->drain);
    if (activation->initial_payload)
    {
        lineReuseBuffer(destination, activation->initial_payload);
        activation->initial_payload = NULL;
    }
    bufferbudgetReservationRelease(&activation->initial_reservation);
    bufferqueueDestroy(&activation->pending);
    bufferbudgetAssertEmpty(&activation->budget);

    // A direct Stop can close both lines. Only the second notification
    // needs a physical hold across the first.
    const bool closing_both = transport != NULL && received == NULL;
    if (closing_both)
        lineRef(destination);
    const bool failed = origin == kReverseClientCloseFailed || worker->stopping || queued_handshake;

    // Registration and both directions of admission are gone. The slot on
    // each line holds its own reference until managed cleanup or Finish.
    if (transport && transport != received && lineCanStartWork(transport, t))
    {
        if (failed)
            tunnelFailLine(t, transport);
        else
            tunnelCloseFrom(t, transport);
    }
    if (destination != received && lineCanStartWork(destination, t))
    {
        if (failed)
            tunnelFailLine(t, destination);
        else
            tunnelCloseFrom(t, destination);
    }
    if (closing_both)
        lineUnref(destination);
    if (! active)
        reverseclientRefill(t, wid);
}

static void reverseclientExpireSpare(local_idle_item_t *item)
{
    reverseclient_pair_t *pair = item->userdata;
    assert(pair->idle_handle == item && pair->phase != kReverseClientPairActive);
    // Expiration and worker drain both settle this item on return.
    pair->idle_handle = NULL;
    reverseclientClosePair(pair, kReverseClientCloseExpired);
}

void reverseclientWriteHandshake(tunnel_t *t, line_t *transport)
{
    // WW owns the only retry. A withdrawn spare is settled by its close or deadline.
    if (tunnelWriteUpstream(t, transport) != kTunnelFlowProceed)
        return;

    reverseclient_pair_t *pair = ((reverseclient_lstate_t *) lineGetState(transport, t))->pair;
    assert(pair->transport_line == transport && ! pair->handshake_submitted);
    reverseclient_tstate_t *ts   = tunnelGetState(t);
    buffer_pool_t          *pool = lineGetBufferPool(transport);
    sbuf_t *buf = bufferpoolGetBestFit(pool, ts->handshake_length, bufferpoolGetLargeBufferPadding(pool));
    memoryCopy(sbufGetMutablePtr(buf), ts->handshake_bytes, ts->handshake_length);
    sbufSetLength(buf, ts->handshake_length);
    // Publish the handshake before activation can arrive.
    pair->handshake_submitted = true;
    if (tunnelSubmitPayload(t, transport, true, buf, NULL, NULL) == kTunnelPayloadRefused)
        tunnelFailLine(t, transport);
}

static void openTransport(void *userdata)
{
    reverseclient_pair_t *pair = userdata;
    tunnelNextUpstreamInit(pair->t, pair->transport_line);
    reverseclientWriteHandshake(pair->t, pair->transport_line);
}

void reverseclientOpenPair(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];
    assert(currentThreadOwnsWorker(wid) && state->refill.connecting_count > 0);

    // Only the timer starts a trial in recovery. A failed batch shares
    // the first delay. Advance once here for the following trial.
    if (state->refill.retry_base_ms)
        spareAdvanceBackoff(&state->refill);

    wloop_t *loop = getWorkerLoop(wid);
    assert(wloopCurrentThreadInNormalCallback(loop));
    if (state->spare_deadlines == NULL)
    {
        state->spare_deadlines = localIdleTableTryCreate(loop);
        if (state->spare_deadlines == NULL)
        {
            spareReleaseOpening(&state->refill);
            return; // Timer admission closed before either line was created.
        }
    }

    // Reserve the deadline before allocating either owned line. Expiration runs on this worker.
    reverseclient_pair_t *pair = memoryAllocate(sizeof(*pair));
    const uint32_t jitter = (uint32_t) ((uint64_t) ts->unused_timeout_ms * kReverseClientExpiryJitterPercent / 100U);
    const uint32_t age_ms = fastRandJittered32(ts->unused_timeout_ms, jitter);
    wloopUpdateTime(loop);
    local_idle_item_t *deadline = localidletableCreateItem(
        state->spare_deadlines, (hash_t) (uintptr_t) pair, pair, reverseclientExpireSpare, age_ms);
    if (UNLIKELY(deadline == NULL))
    {
        // Each live allocation supplies a unique key on its owner worker.
        LOGF("ReverseClient: duplicate spare deadline on worker %u", (unsigned) wid);
        abortProgramNow(1);
    }

    line_t *transport   = lineCreateForTunnel(t, wid);
    line_t *destination = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(transport), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(destination), IP_PROTO_TCP);

    *pair = (reverseclient_pair_t) {.idle_handle      = deadline,
                                    .t                = t,
                                    .transport_line   = transport,
                                    .destination_line = destination,
                                    .refs             = 2, // One per creator slot, through cleanup or received Finish.
                                    .phase            = kReverseClientPairConnecting};
    bufferbudgetInit(
        &pair->activation.budget,
        (buffer_budget_cost_t) {.bytes = kReverseClientPendingBytes, .charge = kReverseClientPendingCharge});
    bufferqueueInitEmpty(&pair->activation.pending);
    bufferqueueAttachBudget(&pair->activation.pending, &pair->activation.budget);
    reverseclientLinestateInitialize(lineGetState(transport, t), pair);
    reverseclientLinestateInitialize(lineGetState(destination, t), pair);
    reverseclientRegisterPair(state, pair);

    // The message or retry timer publishes the pair before its first turn.
    if (! tunnelRunRoot(t, transport, openTransport, pair))
        tunnelFailLine(t, transport);
}
