#include "structure.h"

#include "loggers/network_logger.h"

static reverseclient_thread_box_t *reverseclientPairBox(reverseclient_pair_t *pair)
{
    reverseclient_tstate_t *ts = tunnelGetState(pair->t);
    return &ts->threadlocal_pool[lineGetWID(pair->u)];
}

static void reverseclientRegisterPair(reverseclient_pair_t *pair)
{
    reverseclient_thread_box_t *box = reverseclientPairBox(pair);
    assert(! pair->registered);

    pair->prev = NULL;
    pair->next = box->owned_pairs;
    if (pair->next != NULL)
    {
        pair->next->prev = pair;
    }
    box->owned_pairs = pair;
    pair->registered = true;
}

static void reverseclientUnregisterPair(reverseclient_pair_t *pair)
{
    reverseclient_thread_box_t *box = reverseclientPairBox(pair);
    assert(pair->registered);

    if (pair->prev != NULL)
    {
        pair->prev->next = pair->next;
    }
    else
    {
        assert(box->owned_pairs == pair);
        box->owned_pairs = pair->next;
    }
    if (pair->next != NULL)
    {
        pair->next->prev = pair->prev;
    }
    pair->next       = NULL;
    pair->prev       = NULL;
    pair->registered = false;
}

static void reverseclientReleaseConnectingReservation(reverseclient_thread_box_t *box)
{
    assert(box->connecting_cons_count > 0);
    box->connecting_cons_count--;
}

size_t reverseclientOwnedPairCount(tunnel_t *t, wid_t wid)
{
    reverseclient_tstate_t *ts    = tunnelGetState(t);
    size_t                  count = 0;
    for (reverseclient_pair_t *pair = ts->threadlocal_pool[wid].owned_pairs; pair != NULL; pair = pair->next)
    {
        count++;
    }
    return count;
}

static void reverseclientReleasePairCounter(reverseclient_pair_t *pair)
{
    reverseclient_tstate_t     *ts  = tunnelGetState(pair->t);
    reverseclient_thread_box_t *box = reverseclientPairBox(pair);

    switch (pair->phase)
    {
    case kReverseClientPairConnecting:
        reverseclientReleaseConnectingReservation(box);
        break;
    case kReverseClientPairUnused:
        assert(box->unused_cons_count > 0);
        box->unused_cons_count--;
        break;
    case kReverseClientPairActive:
        atomicDecRelaxed(&ts->reverse_cons);
        break;
    }
}

void reverseclientClosePair(reverseclient_pair_t *pair, reverseclient_close_origin_e origin)
{
    if (pair == NULL)
    {
        return;
    }

    tunnel_t               *t                 = pair->t;
    reverseclient_tstate_t *ts                = tunnelGetState(t);
    line_t                 *ul                = pair->u;
    line_t                 *dl                = pair->d;
    const wid_t             wid               = lineGetWID(ul);
    const bool              finish_upstream   = pair->upstream_init_sent && origin != kReverseClientCloseFromNext;
    const bool              finish_downstream = pair->downstream_init_sent && origin != kReverseClientCloseFromPrev;

    reverseclientUnregisterPair(pair);

    if (pair->idle_handle != NULL)
    {
        pair->idle_handle = NULL;
        if (! idletableRemoveIdleItemByHash(wid, ts->starved_connections, (hash_t) (uintptr_t) pair))
        {
            LOGF("ReverseClient: failed to detach an owned pair from the idle table");
            abortProgramNow(1);
        }
    }

    reverseclientReleasePairCounter(pair);
    if (pair->activation_payload != NULL)
    {
        lineReuseBuffer(ul, pair->activation_payload);
        pair->activation_payload = NULL;
    }
    bufferbudgetReservationRelease(&pair->activation_initial);
    bufferqueueDestroy(&pair->activation_pending);
    bufferbudgetAssertEmpty(&pair->activation_budget);
    /* Detach both callback entry points before either neighbor can reenter close. */
    reverseclientLinestateDestroy(lineGetState(ul, t));
    reverseclientLinestateDestroy(lineGetState(dl, t));

    if (finish_upstream)
    {
        tunnelNextUpStreamFinish(t, ul);
    }
    if (finish_downstream)
    {
        tunnelPrevDownStreamFinish(t, dl);
    }

    /* Both lines are owned here. With their slots and idle entry detached,
     * neither a neighbor nor a nested pair close can destroy them. */
    lineDestroy(ul);
    lineDestroy(dl);

    memoryFree(pair);
    reverseclientInitiateConnectOnWorker(t, wid);
}

static void reverseclientReportOpenFailure(wid_t wid, const char *operation)
{
    LOGF("ReverseClient: failed to %s on worker %u", operation, (unsigned int) wid);
    if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
    {
        abortProgramNow(1);
    }
}

static void reverseclientReportQueueRefusal(wid_t wid, worker_message_cancel_reason_e reason)
{
    switch (reason)
    {
    case kWorkerMessageCancelTargetUnavailable:
    case kWorkerMessageCancelEnqueueFailure:
        reverseclientReportOpenFailure(wid, "admit required connection-start task");
        break;
    case kWorkerMessageCancelAdmissionClosed:
    case kWorkerMessageCancelQuiesced:
    case kWorkerMessageCancelTeardown:
        break;
    }
}

static void reverseclientBeginConnectMessageCleanup(void *arg1, void *arg2, void *arg3,
                                                    worker_message_cancel_reason_e reason)
{
    discard                 arg3;
    const wid_t             wid = (wid_t) (uintptr_t) arg2;
    /* Only the owner queues reserved opens, so synchronous refusal is
     * owner-local. Accepted reservations are settled on the owner before
     * Quiesced. Unstarted worker teardown can only cancel initial refills,
     * which carry no reservation and have a separate cleanup. */
    if (UNLIKELY(! currentThreadOwnsWorker(wid)))
    {
        LOGF("ReverseClient: connecting reservation canceled outside worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }

    reverseclient_tstate_t *ts = tunnelGetState(arg1);
    reverseclientReleaseConnectingReservation(&ts->threadlocal_pool[wid]);
    reverseclientReportQueueRefusal(wid, reason);
}

static void reverseclientBeginConnectMessageReceived(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;

    tunnel_t               *t   = arg1;
    reverseclient_tstate_t *ts  = tunnelGetState(t);
    const wid_t             wid = worker->wid;

    if (! wloopNormalDispatchAllowed(worker->loop))
    {
        reverseclientReleaseConnectingReservation(&ts->threadlocal_pool[wid]);
        return;
    }

    reverseclient_pair_t *pair = memoryAllocate(sizeof(*pair));
    /* The fresh allocation supplies a unique key. The shared table can still
     * refuse index geometry. An expiry can only call back later on this owner. */
    idle_item_t *idle_handle = idletableCreateItem(ts->starved_connections,
                                                   (hash_t) (uintptr_t) pair,
                                                   pair,
                                                   reverseclientOnStarvedConnectionExpire,
                                                   wid,
                                                   (uint64_t) kConnectionStarvationTimeOutSec * 1000U);
    if (UNLIKELY(idle_handle == NULL))
    {
        memoryFree(pair);
        reverseclientReleaseConnectingReservation(&ts->threadlocal_pool[wid]);
        reverseclientReportOpenFailure(wid, "index required connection deadline");
        return;
    }

    line_t *ul = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    line_t *dl = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(ul), IP_PROTO_TCP);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(dl), IP_PROTO_TCP);

    *pair = (reverseclient_pair_t) {
        .idle_handle = idle_handle, .t = t, .u = ul, .d = dl, .phase = kReverseClientPairConnecting};
    bufferbudgetInit(&pair->activation_budget,
                     (buffer_budget_cost_t) {.bytes = kReverseClientPendingBytes, .charge = 8U * 1024U * 1024U});
    bufferqueueInitEmpty(&pair->activation_pending);
    bufferqueueAttachBudget(&pair->activation_pending, &pair->activation_budget);
    reverseclientLinestateInitialize(lineGetState(ul, t), pair);
    reverseclientLinestateInitialize(lineGetState(dl, t), pair);
    reverseclientRegisterPair(pair);

    pair->upstream_init_sent = true;
    if (! lineCallWithRef(ul, tunnelNextUpStreamInit, t))
    {
        return;
    }

    sbuf_t *handshake = bufferpoolGetLargeBuffer(lineGetBufferPool(ul));
    handshake         = sbufReserveSpace(handshake, ts->handshake_length);
    memoryCopy(sbufGetMutablePtr(handshake), ts->handshake_bytes, ts->handshake_length);
    sbufSetLength(handshake, ts->handshake_length);
    tunnelNextUpStreamPayload(t, ul, handshake);
}

void reverseclientInitiateConnectOnWorker(tunnel_t *t, wid_t wid)
{
    assert(currentThreadOwnsWorker(wid));
    if (! wloopNormalDispatchAllowed(getWorkerLoop(wid)))
    {
        return;
    }

    reverseclient_tstate_t     *ts  = tunnelGetState(t);
    reverseclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    if (box->unused_cons_count + box->connecting_cons_count >= ts->min_unused_cons)
    {
        return;
    }
    box->connecting_cons_count++;

    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(wid,
                                               (WorkerMessageCallback) reverseclientBeginConnectMessageReceived,
                                               reverseclientBeginConnectMessageCleanup,
                                               t,
                                               (void *) (uintptr_t) wid,
                                               NULL);
    discard result; /* A refusal has already settled through cleanup. */
}

static void reverseclientInitialRefillCanceled(void *arg1, void *arg2, void *arg3,
                                               worker_message_cancel_reason_e reason)
{
    discard arg1;
    discard arg3;
    reverseclientReportQueueRefusal((wid_t) (uintptr_t) arg2, reason);
}

static void reverseclientInitialRefillReceived(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    reverseclientInitiateConnectOnWorker(arg1, worker->wid);
}

void reverseclientQueueInitialRefill(tunnel_t *t, wid_t wid)
{
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(wid,
                                               (WorkerMessageCallback) reverseclientInitialRefillReceived,
                                               reverseclientInitialRefillCanceled,
                                               t,
                                               (void *) (uintptr_t) wid,
                                               NULL);
    discard result; /* Start never reserves another worker's slots. */
}

void reverseclientOnStarvedConnectionExpire(idle_item_t *idle_con)
{
    reverseclient_pair_t *pair = idle_con->userdata;
    assert(pair != NULL);
    assert(pair->idle_handle == idle_con);
    assert(pair->phase != kReverseClientPairActive);

    pair->idle_handle = NULL;
    LOGW("ReverseClient: an idle connection was closed");
    reverseclientClosePair(pair, kReverseClientCloseInternal);
}
