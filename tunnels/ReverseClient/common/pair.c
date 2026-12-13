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

void reverseclientClosePair(reverseclient_pair_t *pair, reverseclient_close_origin_e origin)
{
    // A sibling Finish can reenter after both line slots have been detached.
    if (pair == NULL)
    {
        return;
    }

    tunnel_t                     *t           = pair->t;
    reverseclient_tstate_t       *ts          = tunnelGetState(t);
    line_t                       *transport   = pair->transport_line;
    line_t                       *destination = pair->destination_line;
    const wid_t                   wid         = lineGetWID(transport);
    reverseclient_worker_state_t *state       = &ts->workers[wid];
    const bool                    active      = pair->phase == kReverseClientPairActive;
    const bool finish_destination             = pair->destination_init_sent && origin != kReverseClientCloseFromPrev;

    reverseclientUnregisterPair(state, pair);
    if (active)
    {
        atomicDecU32Relaxed(&ts->active_pairs);
    }
    else
    {
        const bool healthy_expiry = origin == kReverseClientCloseExpired && pair->phase == kReverseClientPairUnused &&
                                    pair->handshake == kReverseHandshakeSent && pair->activation.header_length == 0;
        reverseclientRemoveSpare(state, pair, healthy_expiry);
    }

    reverseclient_activation_t *activation = &pair->activation;
    if (activation->initial_payload != NULL)
    {
        lineReuseBuffer(transport, activation->initial_payload);
    }
    bufferbudgetReservationRelease(&activation->initial_reservation);
    bufferqueueDestroy(&activation->pending);
    bufferbudgetAssertEmpty(&activation->budget);
    reverseclientLinestateDestroy(lineGetState(transport, t));
    reverseclientLinestateDestroy(lineGetState(destination, t));

    if (origin != kReverseClientCloseFromNext)
    {
        tunnelNextUpStreamFinish(t, transport);
    }
    if (finish_destination)
    {
        tunnelPrevDownStreamFinish(t, destination);
    }
    lineDestroy(transport);
    lineDestroy(destination);
    memoryFree(pair);

    // Activation already replaced active pairs.
    if (! active)
    {
        reverseclientRefill(t, wid);
    }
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

    reverseclient_tstate_t *ts   = tunnelGetState(pair->t);
    buffer_pool_t          *pool = lineGetBufferPool(pair->transport_line);
    sbuf_t *buf = bufferpoolGetBestFit(pool, ts->handshake_length, bufferpoolGetLargeBufferPadding(pool));
    memoryCopy(sbufGetMutablePtr(buf), ts->handshake_bytes, ts->handshake_length);
    sbufSetLength(buf, ts->handshake_length);
    // The handoff can synchronously Resume, activate or close the pair.
    pair->handshake = kReverseHandshakeSent;
    tunnelNextUpStreamPayload(pair->t, pair->transport_line, buf);
}

void reverseclientOpenPair(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t       *ts    = tunnelGetState(t);
    reverseclient_worker_state_t *state = &ts->workers[wid];
    assert(currentThreadOwnsWorker(wid) && state->connecting_count > 0);

    wloop_t *loop = getWorkerLoop(wid);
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

    if (! lineCallWithRef(transport, tunnelNextUpStreamInit, t))
    {
        return;
    }
    pair->handshake = kReverseHandshakePending;
    reverseclientTrySendHandshake(pair);
}
