#include "structure.h"

#include "loggers/network_logger.h"

static preconnectclient_thread_box_t *preconnectclientSpareBox(preconnectclient_spare_t *spare)
{
    preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
    return &ts->threadlocal_pool[lineGetWID(spare->u)];
}

/* Owner-worker only. Clear the slot before suppressing a pending callback. */
void preconnectclientCancelRetry(preconnectclient_thread_box_t *box)
{
    wtimer_t *timer = box->retry_timer;
    if (timer != NULL)
    {
        box->retry_timer = NULL;
        weventSetUserData(timer, NULL);
        wtimerDelete(timer);
    }
}

static void preconnectclientResetRecovery(preconnectclient_thread_box_t *box)
{
    box->failure_streak = 0;
    preconnectclientCancelRetry(box);
}

static void preconnectclientRegisterSpare(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);

    spare->prev = NULL;
    spare->next = box->owned_spares;
    if (spare->next != NULL)
    {
        spare->next->prev = spare;
    }
    box->owned_spares = spare;
}

static void preconnectclientUnregisterSpare(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);

    if (spare->prev != NULL)
    {
        spare->prev->next = spare->next;
    }
    else
    {
        assert(box->owned_spares == spare);
        box->owned_spares = spare->next;
    }
    if (spare->next != NULL)
    {
        spare->next->prev = spare->prev;
    }
    spare->next = NULL;
    spare->prev = NULL;
}

static void preconnectclientReadyPushBack(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);

    spare->ready_next = NULL;
    spare->ready_prev = box->ready_tail;
    if (box->ready_tail != NULL)
    {
        box->ready_tail->ready_next = spare;
    }
    else
    {
        box->ready_head = spare;
    }
    box->ready_tail = spare;
    box->ready_count++;
}

static void preconnectclientReadyRemove(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);

    if (spare->ready_prev != NULL)
    {
        spare->ready_prev->ready_next = spare->ready_next;
    }
    else
    {
        assert(box->ready_head == spare);
        box->ready_head = spare->ready_next;
    }
    if (spare->ready_next != NULL)
    {
        spare->ready_next->ready_prev = spare->ready_prev;
    }
    else
    {
        assert(box->ready_tail == spare);
        box->ready_tail = spare->ready_prev;
    }
    spare->ready_next = NULL;
    spare->ready_prev = NULL;
    assert(box->ready_count > 0);
    box->ready_count--;
}

static void preconnectclientDetachIdleItem(preconnectclient_spare_t *spare)
{
    if (spare->idle_handle == NULL)
    {
        return;
    }

    local_idle_item_t *item = spare->idle_handle;
    spare->idle_handle      = NULL;
    if (! localidletableRemoveIdleItem(preconnectclientSpareBox(spare)->unused_spares, item))
    {
        LOGF("PreConnectClient: failed to detach a spare line from the idle table");
        abortProgramNow(1);
    }
}

static bool preconnectclientSpareStillHandedTo(tunnel_t *t, line_t *d, preconnectclient_spare_t *spare)
{
    preconnectclient_lstate_t *ls = lineGetState(d, t);
    return ls->spare == spare;
}

void preconnectclientCloseSpare(preconnectclient_spare_t *spare, preconnectclient_close_origin_e origin)
{
    tunnel_t                      *t     = spare->t;
    preconnectclient_thread_box_t *box   = preconnectclientSpareBox(spare);
    line_t                        *u     = spare->u;
    line_t                        *d     = spare->d;
    const wid_t                    wid   = lineGetWID(u);
    const bool                     taken = spare->phase == kPreConnectClientSpareActive;

    const bool finish_next = origin != kPreConnectClientCloseFromNext;
    const bool finish_prev = taken && origin != kPreConnectClientCloseFromPrev;

    preconnectclientUnregisterSpare(spare);
    preconnectclientDetachIdleItem(spare);

    switch (spare->phase)
    {
    case kPreConnectClientSpareConnecting:
        assert(box->connecting_count > 0);
        box->connecting_count--;
        break;
    case kPreConnectClientSpareReady:
        preconnectclientReadyRemove(spare);
        break;
    case kPreConnectClientSpareActive:
        break;
    }

    /* Refusing the held backlog also means an unused spare was unusable.
     * It must finish next, unlike a Finish received from next itself. */
    if (! taken && (origin == kPreConnectClientCloseFromNext || origin == kPreConnectClientCloseHeldOverflow) &&
        box->failure_streak < kPreConnectClientFailureStreakCap)
    {
        box->failure_streak++;
    }

    bufferqueueDestroy(&spare->held);
    bufferbudgetAssertEmpty(&spare->held_budget);
    /* Detach both callback entry points before either neighbor can reenter. */
    preconnectclientLinestateDestroy(lineGetState(u, t));
    if (taken)
    {
        preconnectclientLinestateDestroy(lineGetState(d, t));
    }

    if (finish_next)
    {
        tunnelNextUpStreamFinish(t, u);
    }
    if (finish_prev)
    {
        tunnelPrevDownStreamFinish(t, d);
    }
    if (lineIsAlive(u))
    {
        lineDestroy(u);
    }

    memoryFree(spare);
    if (! taken)
    {
        preconnectclientRefill(t, wid);
    }
}

void preconnectclientOnUnusedSpareExpire(local_idle_item_t *item)
{
    preconnectclient_spare_t *spare = item->userdata;
    assert(spare->idle_handle == item);
    spare->idle_handle = NULL;
    preconnectclientExpireUnusedSpare(spare);
}

void preconnectclientExpireUnusedSpare(preconnectclient_spare_t *spare)
{
    assert(spare->phase != kPreConnectClientSpareActive);
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);
    /* A spare that never reached Est is a failed open. A normal ready
     * retirement, rather than Est alone, is evidence of a usable spare. */
    if (spare->phase == kPreConnectClientSpareConnecting)
    {
        if (box->failure_streak < kPreConnectClientFailureStreakCap)
        {
            box->failure_streak++;
        }
    }
    else
    {
        preconnectclientResetRecovery(box);
    }
    preconnectclientCloseSpare(spare, kPreConnectClientCloseInternal);
}

void preconnectclientMarkReady(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);
    assert(spare->phase == kPreConnectClientSpareConnecting);
    assert(box->connecting_count > 0);
    assert(spare->idle_handle != NULL);
    /* Est cannot make a transport usable after its opening deadline. */
    if (getHRTimeUs() / 1000U >= spare->idle_handle->expire_at_ms)
    {
        preconnectclientExpireUnusedSpare(spare);
        return;
    }

    box->connecting_count--;
    spare->phase = kPreConnectClientSpareReady;
    preconnectclientReadyPushBack(spare);
    /* Est may be followed immediately by Finish or held-data refusal.
     * Do not forgive previous failures just for completing a handshake. */

    LOGD("PreConnectClient: spare established, wid: %d ready: %u connecting: %u",
         (int) lineGetWID(spare->u),
         box->ready_count,
         box->connecting_count);
    preconnectclientRefill(spare->t, lineGetWID(spare->u));
}

void preconnectclientTake(preconnectclient_spare_t *spare, line_t *d)
{
    tunnel_t                      *t   = spare->t;
    const wid_t                    wid = lineGetWID(d);
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);
    assert(spare->phase == kPreConnectClientSpareReady);
    assert(lineGetWID(d) == lineGetWID(spare->u));

    preconnectclientReadyRemove(spare);
    preconnectclientDetachIdleItem(spare);
    spare->phase       = kPreConnectClientSpareActive;
    spare->d           = d;
    spare->handing_off = true;
    preconnectclientLinestateInitialize(lineGetState(d, t), spare);

    /* The spare's transport is already established: report it, then replay
     * what next sent while the spare waited, in the order it happened. */
    if (! lineCallWithRef(d, tunnelPrevDownStreamEst, t) || ! preconnectclientSpareStillHandedTo(t, d, spare))
    {
        goto refill;
    }
    if (spare->held_pause)
    {
        spare->held_pause = false;
        if (! lineCallWithRef(d, tunnelPrevDownStreamPause, t) || ! preconnectclientSpareStillHandedTo(t, d, spare))
        {
            goto refill;
        }
    }
    while (bufferqueueGetEntryCount(&spare->held) != 0)
    {
        sbuf_t *buf = bufferqueuePopFront(&spare->held);
        if (! lineCallWithRefWithBuf(d, tunnelPrevDownStreamPayload, t, buf) ||
            ! preconnectclientSpareStillHandedTo(t, d, spare))
        {
            goto refill;
        }
    }
    spare->handing_off = false;
    /* Only a completed handoff clears backoff, not an Est that immediately
     * closes the pair. A closed handoff still owes the pool a replacement. */
    preconnectclientResetRecovery(box);

refill:
    preconnectclientRefill(t, wid);
}

static void preconnectclientOpenSpareMessageCleanup(void *arg1, void *arg2, void *arg3,
                                                    worker_message_cancel_reason_e reason)
{
    discard arg3;

    tunnel_t                  *t   = arg1;
    preconnectclient_tstate_t *ts  = tunnelGetState(t);
    const wid_t                wid = (wid_t) (uintptr_t) arg2;
    if (workerWIDIsRegistered(wid) && ts->threadlocal_pool[wid].connecting_count > 0)
    {
        ts->threadlocal_pool[wid].connecting_count--;
    }
    if (reason == kWorkerMessageCancelEnqueueFailure)
    {
        LOGW("PreConnectClient: could not schedule a spare open on worker %u", (unsigned int) wid);
    }
}

/* The caller transfers one connecting reservation before Init can reenter. */
static void preconnectclientOpenSpare(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    assert(box->connecting_count > 0);

    /* A queued open or retry may already be admitted when shutdown closes
     * the loop. Do not create a line or table after that boundary. */
    wloop_t *loop = getWorkerLoop(wid);
    if (! wloopNormalDispatchAllowed(loop))
    {
        --box->connecting_count;
        return;
    }
    if (box->unused_spares == NULL)
    {
        box->unused_spares = localIdleTableTryCreate(loop);
        if (box->unused_spares == NULL)
        {
            --box->connecting_count;
            /* No timer admission means this worker cannot maintain a pool.
             * Leave real application lines independent of that pool. */
            return;
        }
    }

    preconnectclient_spare_t *spare = memoryAllocateZero(sizeof(*spare));
    line_t                   *u     = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(u), IP_PROTO_TCP);

    *spare = (preconnectclient_spare_t) {.t = t, .u = u, .phase = kPreConnectClientSpareConnecting};
    bufferbudgetInit(
        &spare->held_budget,
        (buffer_budget_cost_t) {.bytes = kPreConnectClientHeldBytes, .charge = kPreConnectClientHeldCharge});
    bufferqueueInitEmpty(&spare->held);
    bufferqueueAttachBudget(&spare->held, &spare->held_budget);
    preconnectclientLinestateInitialize(lineGetState(u, t), spare);
    preconnectclientRegisterSpare(spare);

    /* Spread renewals so spares opened together do not all expire together. */
    const uint32_t age_ms = ts->unused_timeout_ms - fastRandRange32(0, ts->unused_timeout_ms / 8U);
    spare->idle_handle    = localidletableCreateItem(
        box->unused_spares, (hash_t) (uintptr_t) spare, spare, preconnectclientOnUnusedSpareExpire, age_ms);
    if (UNLIKELY(spare->idle_handle == NULL))
    {
        /* A fresh spare has a unique key on its owner worker. Duplicate
         * insertion is an invariant failure, not a recoverable open failure. */
        LOGF("PreConnectClient: duplicate unused spare idle-table key");
        abortProgramNow(1);
    }

    tunnelNextUpStreamInit(t, u);
}

static void preconnectclientOpenSpareMessageReceived(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;

    tunnel_t                      *t   = arg1;
    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    const wid_t                    wid = worker->wid;
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];

    /* A healthy open may have been queued before a different spare failed.
     * Return its reservation instead of starting another connection during
     * recovery. Already-initialized connections settle normally. */
    if (box->failure_streak != 0)
    {
        assert(box->connecting_count > 0);
        box->connecting_count--;
        preconnectclientRefill(t, wid);
        return;
    }
    preconnectclientOpenSpare(t, wid);
}

static uint32_t preconnectclientRetryDelayMs(const preconnectclient_thread_box_t *box)
{
    if (box->failure_streak == 0)
    {
        return 0;
    }

    uint32_t       delay = kPreConnectClientRetryBaseMs;
    const uint32_t steps = box->failure_streak - 1U;
    for (uint32_t i = 0; i < steps && delay < kPreConnectClientRetryMaxMs; ++i)
    {
        delay *= 2U;
    }
    delay = min(delay, (uint32_t) kPreConnectClientRetryMaxMs);
    return fastRandJittered32(delay, delay / 4U);
}

static void preconnectclientRetryTimerFired(wtimer_t *timer)
{
    tunnel_t *t = weventGetUserdata(timer);
    if (t == NULL)
    {
        return;
    }

    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    const wid_t                    wid = getCurrentWorkerWID();
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    assert(box->retry_timer == timer);
    /* A due one-shot is reclaimed by the loop. Retire our handle before
     * opening a spare, since Init may synchronously fail or report Est. */
    box->retry_timer = NULL;
    weventSetUserData(timer, NULL);

    if (box->failure_streak == 0 || box->connecting_count != 0 || box->ready_count >= ts->minimum_unused)
    {
        preconnectclientRefill(t, wid);
        return;
    }

    box->connecting_count++;
    preconnectclientOpenSpare(t, wid);
}

/* Healthy workers reserve only a bounded window of opens. Each Est or
 * retirement replenishes it. Recovery waits for existing reservations to
 * settle, then owns either one delayed trial or one connecting trial. */
void preconnectclientRefill(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];
    assert(currentThreadOwnsWorker(wid));

    wloop_t *loop = getWorkerLoop(wid);
    if (! wloopNormalDispatchAllowed(loop))
    {
        return;
    }

    if (box->failure_streak != 0)
    {
        if (box->retry_timer != NULL || box->connecting_count != 0 || box->ready_count >= ts->minimum_unused)
        {
            return;
        }
        /* The exact deadline is monotonic and is never reset by pool misses. */
        const uint32_t delay = preconnectclientRetryDelayMs(box);
        box->retry_timer     = wtimerAddDeadline(loop, preconnectclientRetryTimerFired, delay);
        if (UNLIKELY(box->retry_timer == NULL))
        {
            /* Timer admission may close after the precheck. No reservation
             * was made; shutdown or a later refill settles the pool. */
            return;
        }
        weventSetUserData(box->retry_timer, t);
        LOGD("PreConnectClient (%s): worker %u retry scheduled in %u ms",
             t->node != NULL ? t->node->name : "",
             (unsigned int) wid,
             (unsigned int) delay);
        return;
    }

    assert(box->retry_timer == NULL);
    while (box->connecting_count < kPreConnectClientMaxOpening &&
           box->ready_count + box->connecting_count < ts->minimum_unused)
    {
        box->connecting_count++;
        if (UNLIKELY(
                sendWorkerMessageForceQueueWithCleanup(wid,
                                                       (WorkerMessageCallback) preconnectclientOpenSpareMessageReceived,
                                                       preconnectclientOpenSpareMessageCleanup,
                                                       t,
                                                       (void *) (uintptr_t) wid,
                                                       NULL) != kWorkerMessageSubmitAccepted))
        {
            /* The cleanup already returned the reservation. Lines arriving
             * with no ready spare request a refill. */
            return;
        }
    }
}

static void preconnectclientRefillMessageReceived(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;
    preconnectclientRefill((tunnel_t *) arg1, worker->wid);
}

void preconnectclientRequestRefillOnWorker(tunnel_t *t, wid_t wid)
{
    if (sendWorkerMessageForceQueueWithCleanup(
            wid, (WorkerMessageCallback) preconnectclientRefillMessageReceived, NULL, t, NULL, NULL) !=
        kWorkerMessageSubmitAccepted)
    {
        LOGD("PreConnectClient: initial spare opens were not scheduled on worker %u", (unsigned int) wid);
    }
}
