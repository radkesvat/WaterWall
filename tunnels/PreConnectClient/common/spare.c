#include "structure.h"

#include "loggers/network_logger.h"

static preconnectclient_worker_pool_t *preconnectclientSparePool(preconnectclient_spare_t *spare)
{
    preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
    return &ts->workers[lineGetWID(spare->carrier)];
}

static void preconnectclientResetRecovery(preconnectclient_worker_pool_t *pool)
{
    pool->failure_streak = 0;
    wtimerDeleteAndClear(&pool->retry_timer);
}

static void preconnectclientRecordFailure(preconnectclient_worker_pool_t *pool)
{
    if (pool->failure_streak < kPreConnectClientFailureStreakCap)
    {
        pool->failure_streak++;
    }
}

static void preconnectclientRegisterSpare(preconnectclient_worker_pool_t *pool, preconnectclient_spare_t *spare)
{
    spare->owned_prev = NULL;
    spare->owned_next = pool->owned_spares;
    if (spare->owned_next != NULL)
    {
        spare->owned_next->owned_prev = spare;
    }
    pool->owned_spares = spare;
}

static void preconnectclientUnregisterSpare(preconnectclient_worker_pool_t *pool, preconnectclient_spare_t *spare)
{
    if (spare->owned_prev != NULL)
    {
        spare->owned_prev->owned_next = spare->owned_next;
    }
    else
    {
        assert(pool->owned_spares == spare);
        pool->owned_spares = spare->owned_next;
    }
    if (spare->owned_next != NULL)
    {
        spare->owned_next->owned_prev = spare->owned_prev;
    }
    spare->owned_next = NULL;
    spare->owned_prev = NULL;
}

static void preconnectclientReadyPushBack(preconnectclient_worker_pool_t *pool, preconnectclient_spare_t *spare)
{
    spare->ready_next = NULL;
    spare->ready_prev = pool->ready_tail;
    if (pool->ready_tail != NULL)
    {
        pool->ready_tail->ready_next = spare;
    }
    else
    {
        pool->ready_head = spare;
    }
    pool->ready_tail = spare;
    pool->ready_count++;
}

static void preconnectclientReadyRemove(preconnectclient_worker_pool_t *pool, preconnectclient_spare_t *spare)
{
    if (spare->ready_prev != NULL)
    {
        spare->ready_prev->ready_next = spare->ready_next;
    }
    else
    {
        assert(pool->ready_head == spare);
        pool->ready_head = spare->ready_next;
    }
    if (spare->ready_next != NULL)
    {
        spare->ready_next->ready_prev = spare->ready_prev;
    }
    else
    {
        assert(pool->ready_tail == spare);
        pool->ready_tail = spare->ready_prev;
    }
    spare->ready_next = NULL;
    spare->ready_prev = NULL;
    assert(pool->ready_count > 0);
    pool->ready_count--;
}

static void preconnectclientDetachIdleItem(preconnectclient_spare_t *spare)
{
    if (spare->idle_handle == NULL)
    {
        return;
    }

    local_idle_item_t *item = spare->idle_handle;
    spare->idle_handle      = NULL;
    if (! localidletableRemoveIdleItem(item->table, item))
    {
        LOGF("PreConnectClient: failed to detach a spare line from the idle table");
        abortProgramNow(1);
    }
}

void preconnectclientCloseSpare(preconnectclient_spare_t *spare, preconnectclient_close_origin_e origin)
{
    tunnel_t                       *t           = spare->t;
    preconnectclient_worker_pool_t *pool        = preconnectclientSparePool(spare);
    line_t                         *carrier     = spare->carrier;
    line_t                         *application = spare->application;
    const wid_t                     wid         = lineGetWID(carrier);
    const bool                      taken       = spare->phase == kPreConnectClientSpareActive;

    const bool finish_next = origin != kPreConnectClientCloseFromNext;
    const bool finish_prev = taken && origin != kPreConnectClientCloseFromPrev;

    if (pool->open_feedback.line == carrier)
        tunnelCancelFeedback(&pool->open_feedback);
    preconnectclientUnregisterSpare(pool, spare);
    preconnectclientDetachIdleItem(spare);

    switch (spare->phase)
    {
    case kPreConnectClientSpareConnecting:
        assert(pool->connecting_count > 0);
        pool->connecting_count--;
        break;
    case kPreConnectClientSpareReady:
        preconnectclientReadyRemove(pool, spare);
        break;
    case kPreConnectClientSpareActive:
        break;
    }

    /* Both peer closure and backlog refusal make an unused spare unusable. */
    if (! taken && (origin == kPreConnectClientCloseFromNext || origin == kPreConnectClientCloseHeldOverflow))
    {
        preconnectclientRecordFailure(pool);
    }

    tunnelCancelFeedback(&spare->delivery);
    if (origin == kPreConnectClientCloseFromNext && spare->handing_off && ! carrier->aborting && ! spare->read_paused &&
        lineCanStartWork(application, t))
    {
        // Ready server-first data precedes Finish. A blocked receiver
        // cancels its own remainder. No future callback owns this queue.
        while (bufferqueueGetEntryCount(&spare->pending_payloads) &&
               tunnelPayloadFitsQueue(application, false, bufferqueueFront(&spare->pending_payloads)))
            tunnelPrevDownstreamPayload(t, application, bufferqueuePopFront(&spare->pending_payloads));
    }
    bufferqueueDestroy(&spare->pending_payloads);
    bufferbudgetAssertEmpty(&spare->pending_budget);
    /* Unlink the pair before any notification. A queued Finish can win
     * the peer slot before its local close reaches the worker FIFO. */
    preconnectclient_lstate_t *carrier_state = lineGetState(carrier, t);
    carrier_state->spare                     = NULL;
    if (taken)
    {
        preconnectclient_lstate_t *application_state = lineGetState(application, t);
        application_state->spare                     = NULL;
    }
    memoryFree(spare);

    /* Worker Stop can retire both halves from outside dispatch. Keep
     * the detached application allocation through the carrier close. */
    if (finish_prev && finish_next)
        lineRef(application);
    if (finish_next)
        tunnelCloseFrom(t, carrier, preconnectclientLinestateDestroy);
    else
        preconnectclientLinestateDestroy(t, carrier);

    if (finish_prev)
    {
        if (lineCanStartWork(application, t))
            tunnelCloseFrom(t, application, preconnectclientLinestateDestroy);
        if (finish_next)
            lineUnref(application);
    }
    else if (taken)
        preconnectclientLinestateDestroy(t, application);

    if (! taken)
    {
        preconnectclientRefill(t, wid);
    }
}

static void preconnectclientOnUnusedSpareExpire(local_idle_item_t *item)
{
    preconnectclient_spare_t *spare = item->userdata;
    assert(spare->idle_handle == item);
    assert(item->expiring);
    preconnectclientExpireUnusedSpare(spare);
}

void preconnectclientExpireUnusedSpare(preconnectclient_spare_t *spare)
{
    assert(spare->phase != kPreConnectClientSpareActive);
    preconnectclient_worker_pool_t *pool = preconnectclientSparePool(spare);
    /* A spare that never reached Est is a failed open. A normal ready
     * retirement, rather than Est alone, is evidence of a usable spare. */
    if (spare->phase == kPreConnectClientSpareConnecting)
    {
        preconnectclientRecordFailure(pool);
    }
    else
    {
        preconnectclientResetRecovery(pool);
    }
    preconnectclientCloseSpare(spare, kPreConnectClientCloseInternal);
}

void preconnectclientMarkReady(preconnectclient_spare_t *spare)
{
    preconnectclient_worker_pool_t *pool = preconnectclientSparePool(spare);
    assert(spare->phase == kPreConnectClientSpareConnecting);
    assert(pool->connecting_count > 0);
    assert(spare->idle_handle != NULL);
    /* Est cannot make a transport usable after its opening deadline. */
    if (getHRTimeUs() / 1000U >= spare->idle_handle->expire_at_ms)
    {
        preconnectclientExpireUnusedSpare(spare);
        return;
    }

    pool->connecting_count--;
    spare->phase = kPreConnectClientSpareReady;
    preconnectclientReadyPushBack(pool, spare);

    /* Est can be followed immediately by Finish. Keep the current failure streak. */
    LOGD("PreConnectClient: spare established, wid: %d ready: %u connecting: %u",
         (int) lineGetWID(spare->carrier),
         pool->ready_count,
         pool->connecting_count);
    preconnectclientRefill(spare->t, lineGetWID(spare->carrier));
}

void preconnectclientTake(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t                       *t    = spare->t;
    const wid_t                     wid  = lineGetWID(application);
    preconnectclient_worker_pool_t *pool = preconnectclientSparePool(spare);
    assert(spare->phase == kPreConnectClientSpareReady);
    assert(lineGetWID(application) == lineGetWID(spare->carrier));

    preconnectclientReadyRemove(pool, spare);
    preconnectclientDetachIdleItem(spare);

    /* A submitted replay ends recovery. A later owner Finish cannot
     * undo that selection, even if it arrives during Est delivery. */
    preconnectclientHandoff(spare, application);
    preconnectclientResetRecovery(pool);
    preconnectclientRefill(t, wid);
}

static void preconnectclientInitSettled(void *userdata)
{
    preconnectclient_spare_t *spare = userdata;
    preconnectclientRefill(spare->t, lineGetWID(spare->carrier));
}

/* A worker message or retry timer transfers one connecting reservation.
 * The owner publishes it before Init and retains it through any reply. */
void preconnectclientOpenSpare(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    assert(pool->connecting_count > 0 && ! tunnelFeedbackPending(&pool->open_feedback));

    wloop_t *loop = getWorkerLoop(wid);
    assert(wloopCurrentThreadInNormalCallback(loop));
    if (pool->unused_spares == NULL)
    {
        pool->unused_spares = localIdleTableTryCreate(loop);
        if (pool->unused_spares == NULL)
        {
            --pool->connecting_count;
            /* No timer admission means this worker cannot maintain a pool.
             * Leave real application lines independent of that pool. */
            return;
        }
    }

    preconnectclient_spare_t *spare   = memoryAllocate(sizeof(*spare));
    line_t                   *carrier = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(carrier), IP_PROTO_TCP);

    *spare = (preconnectclient_spare_t) {.t = t, .carrier = carrier, .phase = kPreConnectClientSpareConnecting};
    bufferbudgetInit(
        &spare->pending_budget,
        (buffer_budget_cost_t) {.bytes = kPreConnectClientHeldBytes, .charge = kPreConnectClientHeldCharge});
    bufferqueueInitEmpty(&spare->pending_payloads);
    bufferqueueAttachBudget(&spare->pending_payloads, &spare->pending_budget);
    preconnectclientLinestateInitialize(lineGetState(carrier, t), spare);
    preconnectclientRegisterSpare(pool, spare);

    /* Spread renewals for spares opened together. */
    const uint32_t age_ms = ts->unused_timeout_ms - fastRandRange32(0, ts->unused_timeout_ms / 8U);
    /* The idle table reads cached loop time. Start the deadline at this open,
     * even if earlier callbacks occupied most of the current turn. */
    wloopUpdateTime(loop);
    spare->idle_handle = localidletableCreateItem(
        pool->unused_spares, (hash_t) (uintptr_t) spare, spare, preconnectclientOnUnusedSpareExpire, age_ms);
    if (UNLIKELY(spare->idle_handle == NULL))
    {
        /* A fresh spare has a unique key on its owner worker. Duplicate
         * insertion is an invariant failure, not a recoverable open failure. */
        LOGF("PreConnectClient: duplicate unused spare idle-table key");
        abortProgramNow(1);
    }

    tunnelNextUpstreamInit(t, carrier);
    if (tunnelDispatchHasRunnableEntries(carrier) &&
        ! tunnelAfterFeedback(carrier, &pool->open_feedback, preconnectclientInitSettled, spare))
        preconnectclientCloseSpare(spare, kPreConnectClientCloseInternal);
}
