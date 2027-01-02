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
    if (pair->spare_established)
        spareReleaseUnused(&state->refill);
    else
        spareReleaseOpening(&state->refill);

    if (healthy)
        spareResetBackoff(&state->refill);
    else if (! state->refill.retry_base_ms)
        spareAdvanceBackoff(&state->refill);
}

static line_t *createPairLine(reverseclient_pair_t *pair, wid_t wid)
{
    line_t *line = lineCreateForTunnel(pair->t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(line), IP_PROTO_TCP);
    reverseclientLinestateInitialize(lineGetState(line, pair->t), pair);
    ++pair->refs;
    return line;
}

void reverseclientActivate(reverseclient_pair_t *pair)
{
    reverseclient_tstate_t *ts  = tunnelGetState(pair->t);
    const wid_t             wid = lineGetWID(pair->transport_line);
    assert(pair->idle_handle && ! pair->destination_line);
    reverseclientRemoveSpare(&ts->workers[wid], pair, true);
    pair->destination_line = createPairLine(pair, wid);
    atomicIncU32Relaxed(&ts->active_pairs);
    reverseclientRefill(pair->t, wid);
    tunnelSelectUpstreamInit(pair->t, pair->destination_line, ts->destination_entry);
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

static void closePairLine(tunnel_t *t, line_t *line, bool failed)
{
    if (! lineCanStartWork(line, t))
        return;
    if (failed)
        tunnelFailLine(t, line);
    else
        tunnelCloseFrom(t, line);
}

static void closeSpare(reverseclient_pair_t *pair, reverseclient_close_origin_e origin)
{
    tunnel_t                     *t         = pair->t;
    line_t                       *transport = pair->transport_line;
    const wid_t                   wid       = lineGetWID(transport);
    reverseclient_tstate_t       *ts        = tunnelGetState(t);
    reverseclient_worker_state_t *worker    = &ts->workers[wid];
    if (! pair->handshake_submitted)
        tunnelCancelUpstreamRetry(t, transport);

    // A withdrawn spare has no consumer for a handshake still queued at the first hop.
    const bool queued_handshake = reverseclientHandshakeQueued(pair);
    // A queued activation fragment can keep Finish parked after transport withdrawal.
    const bool healthy_expiry = origin == kReverseClientCloseExpired && pair->spare_established &&
                                pair->handshake_submitted && ! queued_handshake && pair->activation.remaining == 0 &&
                                ! tunnelInputHasItem(t, transport, false) && tunnelCanSend(t, transport, true);
    pair->closing = true;
    reverseclientUnregisterPair(worker, pair);
    reverseclientRemoveSpare(worker, pair, healthy_expiry);

    // Closing the only creator slot can free the pair immediately.
    if (origin != kReverseClientCloseTransport)
        closePairLine(t, transport, origin == kReverseClientCloseFailed || queued_handshake);
    reverseclientRefill(t, wid);
}

void reverseclientClosePair(reverseclient_pair_t *pair, reverseclient_close_origin_e origin)
{
    if (pair->closing)
    {
        // An earlier received Finish won over a queued close.
        assert(origin == kReverseClientCloseTransport || origin == kReverseClientCloseDestination);
        return;
    }
    if (! pair->destination_line)
    {
        closeSpare(pair, origin);
        return;
    }

    tunnel_t                     *t           = pair->t;
    line_t                       *transport   = pair->transport_line;
    line_t                       *destination = pair->destination_line;
    reverseclient_tstate_t       *ts          = tunnelGetState(t);
    const wid_t                   wid         = lineGetWID(destination);
    reverseclient_worker_state_t *worker      = &ts->workers[wid];
    reverseclient_activation_t   *activation  = &pair->activation;

    if (transport)
        tunnelCancelNotify(t, transport, true, kNotifyPressure);
    tunnelCancelNotify(t, destination, true, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
    if (origin == kReverseClientCloseTransport && ! transport->aborting && lineCanStartWork(destination, t) &&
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

    pair->closing = true;
    reverseclientUnregisterPair(worker, pair);
    atomicDecU32Relaxed(&ts->active_pairs);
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
    const bool close_transport   = transport && origin != kReverseClientCloseTransport;
    const bool close_destination = origin != kReverseClientCloseDestination;
    const bool closing_both      = close_transport && close_destination;
    const bool failed            = origin == kReverseClientCloseFailed;
    if (closing_both)
        lineRef(destination);

    // Registration and both directions of admission are gone. The slot on
    // each line holds its own reference until managed cleanup or Finish.
    if (close_transport)
        closePairLine(t, transport, failed);
    if (close_destination)
        closePairLine(t, destination, failed);
    if (closing_both)
        lineUnref(destination);
}

static void reverseclientExpireSpare(local_idle_item_t *item)
{
    reverseclient_pair_t *pair = item->userdata;
    assert(pair->idle_handle == item && ! pair->destination_line);
    // Only natural expiry can retire a healthy spare. Worker drain forces Abort.
    pair->idle_handle = NULL;
    reverseclientClosePair(pair, item->expiring ? kReverseClientCloseExpired : kReverseClientCloseFailed);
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
        state->spare_deadlines = localIdleTableCreate(loop);

    // Reserve the deadline before opening the transport. Expiration runs on this worker.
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

    *pair                = (reverseclient_pair_t) {.idle_handle = deadline, .t = t};
    line_t *transport    = createPairLine(pair, wid);
    pair->transport_line = transport;
    reverseclientRegisterPair(state, pair);

    // The message or retry timer publishes the pair before its first turn.
    if (! tunnelRunRoot(t, transport, openTransport, pair))
        tunnelFailLine(t, transport);
}
