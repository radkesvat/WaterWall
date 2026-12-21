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
        assert(state->connecting_count > 0);
        --state->connecting_count;
    }
    else
    {
        assert(pair->phase == kReverseClientPairUnused && state->unused_count > 0);
        --state->unused_count;
    }

    // Est alone is insufficient. A transport can close immediately after Est.
    if (healthy)
    {
        state->retry_base_ms = 0;
        wtimerDeleteAndClear(&state->retry_timer);
    }
    else if (state->retry_base_ms == 0)
    {
        state->retry_base_ms = kReverseClientRetryBaseMs;
    }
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

static void cleanupLine(tunnel_t *t, line_t *line)
{
    reverseclient_lstate_t *ls   = lineGetState(line, t);
    reverseclient_pair_t   *pair = ls->pair;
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
    reverseclientClosePair(pair, kReverseClientCloseInternal);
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
        cleanupLine(t, received);
        return;
    }
    reverseclient_tstate_t       *ts         = tunnelGetState(t);
    const wid_t                   wid        = lineGetWID(destination);
    reverseclient_worker_state_t *worker     = &ts->workers[wid];
    const bool                    active     = pair->phase == kReverseClientPairActive;
    reverseclient_activation_t   *activation = &pair->activation;

    if (transport != NULL && worker->open_feedback.line == transport)
    {
        tunnelCancelFeedback(&worker->open_feedback);
        // Activation released this spare's capacity while refill was held.
        if (active)
            reverseclientRefill(t, wid);
    }

    tunnelCancelFeedback(&pair->delivery);
    if (origin == kReverseClientCloseTransport && ! transport->aborting && ! worker->stopping &&
        pair->destination_init_sent && lineCanStartWork(destination, t) &&
        (activation->initial_payload != NULL || bufferqueueGetEntryCount(&activation->pending) != 0 ||
         (activation->dispatching && tunnelPayloadPending(destination, true))))
    {
        // The destination may still be waiting for Init. Its original
        // reservation and FIFO survive an orderly EOF on the transport.
        pair->transport_line            = NULL;
        pair->pending_destination_pause = false;
        cleanupLine(t, transport);
        closeDrainBegin(&pair->drain, NULL, activationExpired);
        if (! closeDrainArm(&pair->drain, getCurrentWorkerLoop()))
        {
            reverseclientClosePair(pair, kReverseClientCloseInternal);
            return;
        }
        reverseclientScheduleWake(pair);
        return;
    }

    pair->closing = true;
    reverseclientUnregisterPair(worker, pair);
    if (active)
        atomicDecU32Relaxed(&ts->active_pairs);
    else
    {
        const bool healthy_expiry = origin == kReverseClientCloseExpired && pair->phase == kReverseClientPairUnused &&
                                    pair->handshake == kReverseHandshakeSent && activation->header_length == 0;
        reverseclientRemoveSpare(worker, pair, healthy_expiry);
    }
    if (wloopDeferPending(&pair->wake))
        discard wloopDeferCancel(getWorkerLoop(wid), &pair->wake);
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
    if (received != NULL)
        cleanupLine(t, received);

    // Registration and both directions of admission are gone. The slot on
    // each line holds its own reference until managed cleanup or Finish.
    if (transport && transport != received && lineCanStartWork(transport, t))
        tunnelCloseFrom(t, transport, cleanupLine);
    if (destination != received && lineCanStartWork(destination, t))
        tunnelCloseFrom(t, destination, cleanupLine);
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

void reverseclientTrySendHandshake(reverseclient_pair_t *pair)
{
    if (pair->handshake != kReverseHandshakePending || pair->pending_destination_pause)
    {
        return;
    }

    if (tunnelDispatchHasRunnableEntries(pair->transport_line))
    {
        reverseclientScheduleWake(pair);
        return;
    }
    reverseclient_tstate_t *ts   = tunnelGetState(pair->t);
    buffer_pool_t          *pool = lineGetBufferPool(pair->transport_line);
    sbuf_t *buf = bufferpoolGetBestFit(pool, ts->handshake_length, bufferpoolGetLargeBufferPadding(pool));
    memoryCopy(sbufGetMutablePtr(buf), ts->handshake_bytes, ts->handshake_length);
    sbufSetLength(buf, ts->handshake_length);
    // Activation and repeated Resume must see that this handoff has been submitted.
    pair->handshake = kReverseHandshakeSent;
    tunnelNextUpstreamPayload(pair->t, pair->transport_line, buf);
}

static void reverseclientOpenSettled(void *userdata)
{
    reverseclient_pair_t *pair = userdata;
    reverseclientRefill(pair->t, lineGetWID(pair->transport_line));
}

static void reverseclientInitSettled(void *userdata)
{
    reverseclient_pair_t         *pair      = userdata;
    line_t                       *transport = pair->transport_line;
    reverseclient_tstate_t       *ts        = tunnelGetState(pair->t);
    reverseclient_worker_state_t *state     = &ts->workers[lineGetWID(transport)];
    assert(pair->handshake == kReverseHandshakeInitializing);
    pair->handshake = kReverseHandshakePending;
    reverseclientTrySendHandshake(pair);
    // The handshake itself may trigger immediate refusal. A paused
    // handshake stays with the pair and never blocks the opening window.
    if (! tunnelDispatchHasRunnableEntries(transport))
        reverseclientOpenSettled(pair);
    else if (! tunnelAfterFeedback(transport, &state->open_feedback, reverseclientOpenSettled, pair))
        reverseclientClosePair(pair, kReverseClientCloseInternal);
}

void reverseclientOpenPair(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];
    assert(currentThreadOwnsWorker(wid) && state->connecting_count > 0 &&
           ! tunnelFeedbackPending(&state->open_feedback));

    wloop_t *loop = getWorkerLoop(wid);
    assert(wloopCurrentThreadInNormalCallback(loop));
    if (state->spare_deadlines == NULL)
    {
        state->spare_deadlines = localIdleTableTryCreate(loop);
        if (state->spare_deadlines == NULL)
        {
            --state->connecting_count;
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
                                    .phase            = kReverseClientPairConnecting,
                                    .handshake        = kReverseHandshakeInitializing};
    bufferbudgetInit(
        &pair->activation.budget,
        (buffer_budget_cost_t) {.bytes = kReverseClientPendingBytes, .charge = kReverseClientPendingCharge});
    bufferqueueInitEmpty(&pair->activation.pending);
    bufferqueueAttachBudget(&pair->activation.pending, &pair->activation.budget);
    reverseclientLinestateInitialize(lineGetState(transport, t), pair);
    reverseclientLinestateInitialize(lineGetState(destination, t), pair);
    reverseclientRegisterPair(state, pair);

    // Only the owner message or retry timer starts a pair. A rejected
    // Init queues Finish until that callback returns. Pair cleanup cancels
    // this record before either creator slot retires.
    tunnelNextUpstreamInit(t, transport);
    if (! tunnelDispatchHasRunnableEntries(transport))
        reverseclientInitSettled(pair);
    else if (! tunnelAfterFeedback(transport, &state->open_feedback, reverseclientInitSettled, pair))
        reverseclientClosePair(pair, kReverseClientCloseInternal);
}
