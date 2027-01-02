#include "structure.h"

#include "loggers/network_logger.h"

static preconnectclient_worker_pool_t *preconnectclientSparePool(preconnectclient_spare_t *spare)
{
    preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
    return &ts->workers[lineGetWID(spare->carrier)];
}

static void preconnectclientReadyRemove(preconnectclient_worker_pool_t *pool, preconnectclient_spare_t *spare)
{
    assert(preconnectclientSpareReady(spare));
    list_del_init(&spare->ready_entry);
    spareReleaseUnused(&pool->refill);
}

static void preconnectclientDetachIdleItem(preconnectclient_spare_t *spare)
{
    assert(spare->idle_handle != NULL);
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
    const bool                      taken       = application != NULL;

    const bool finish_next = origin != kPreConnectClientCloseFromNext;
    const bool finish_prev = taken && origin != kPreConnectClientCloseFromPrev;

    list_del(&spare->owned_entry);
    if (taken)
    {
        tunnelCancelNotify(t, application, false, kNotifyPressure | kNotifyDelivery | kNotifyWritable);
        tunnelCancelNotify(t, carrier, true, kNotifyPressure);
        tunnelCancelNotify(t, carrier, false, kNotifyIdle);
    }
    else
    {
        preconnectclientDetachIdleItem(spare);
        if (preconnectclientSpareReady(spare))
            preconnectclientReadyRemove(pool, spare);
        else
            spareReleaseOpening(&pool->refill);

        // Withdrawal can precede peer Finish. Count each unused failure, even within a batch.
        if (origin == kPreConnectClientCloseFromNext || origin == kPreConnectClientCloseWithdrawn)
            spareAdvanceBackoff(&pool->refill);
    }

    const bool failed =
        carrier->aborting || (taken && application->aborting) || wloopIsQuiescing(getCurrentWorkerLoop());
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
    {
        if (failed)
            tunnelFailLine(t, carrier);
        else if (tunnelFinishIsDeferred(t, carrier))
            tunnelCompleteFinish(t, carrier);
        else
        {
            /* The spare has no consumer. Cancel parked replies so the
             * companion close can run without a handoff wake. */
            tunnelDiscardInput(t, carrier, false);
            tunnelCloseFrom(t, carrier);
        }
    }
    if (finish_prev)
    {
        if (failed)
            tunnelFailLine(t, application);
        else if (lineCanStartWork(application, t))
            tunnelCloseFrom(t, application);
        if (finish_next)
            lineUnref(application);
    }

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
    assert(spare->application == NULL);
    // Finish can wait behind a greeting even after a ready spare lost its write edge.
    const bool healthy = preconnectclientSpareReady(spare) && tunnelCanSend(spare->t, spare->carrier, true);
    if (healthy)
        spareResetBackoff(&preconnectclientSparePool(spare)->refill);
    preconnectclientCloseSpare(spare, healthy ? kPreConnectClientCloseInternal : kPreConnectClientCloseWithdrawn);
}

void preconnectclientMarkReady(preconnectclient_spare_t *spare)
{
    preconnectclient_worker_pool_t *pool = preconnectclientSparePool(spare);
    assert(spare->application == NULL && ! preconnectclientSpareReady(spare));
    assert(spare->idle_handle != NULL);
    /* Est cannot make a transport usable after its opening deadline. */
    if (getHRTimeUs() / 1000U >= spare->idle_handle->expire_at_ms)
    {
        preconnectclientExpireUnusedSpare(spare);
        return;
    }

    if (! tunnelCanSend(spare->t, spare->carrier, true))
    {
        // Est and withdrawal can share a batch. Do not publish a
        // transport that cannot take the application's first write.
        preconnectclientCloseSpare(spare, kPreConnectClientCloseWithdrawn);
        return;
    }
    list_add_tail(&spare->ready_entry, &pool->ready_spares);
    spareMarkEstablished(&pool->refill);

    LOGD("PreConnectClient: spare established, wid: %d ready: %u connecting: %u",
         (int) lineGetWID(spare->carrier),
         pool->refill.unused_count,
         pool->refill.connecting_count);
    preconnectclientRefill(spare->t, lineGetWID(spare->carrier));
}

void preconnectclientTake(preconnectclient_spare_t *spare, line_t *application)
{
    tunnel_t                       *t    = spare->t;
    const wid_t                     wid  = lineGetWID(application);
    preconnectclient_worker_pool_t *pool = preconnectclientSparePool(spare);
    assert(preconnectclientSpareReady(spare) && tunnelCanSend(t, spare->carrier, true));
    assert(lineGetWID(application) == lineGetWID(spare->carrier));

    preconnectclientReadyRemove(pool, spare);
    preconnectclientDetachIdleItem(spare);

    /* A submitted replay ends recovery. A later owner Finish cannot
     * undo that selection, even if it arrives during Est delivery. */
    preconnectclientHandoff(spare, application);
    spareResetBackoff(&pool->refill);
    preconnectclientRefill(t, wid);
}

static void openCarrier(void *userdata)
{
    preconnectclient_spare_t *spare = userdata;
    tunnelNextUpstreamInit(spare->t, spare->carrier);
}

/* A worker message or retry timer transfers one connecting reservation.
 * The owner publishes it before Init and retains it through any reply. */
void preconnectclientOpenSpare(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    assert(currentThreadOwnsWorker(wid));
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    assert(pool->refill.connecting_count > 0);

    wloop_t *loop = getWorkerLoop(wid);
    assert(wloopCurrentThreadInNormalCallback(loop));
    if (pool->unused_spares == NULL)
    {
        pool->unused_spares = localIdleTableTryCreate(loop);
        if (pool->unused_spares == NULL)
        {
            spareReleaseOpening(&pool->refill);
            /* No timer admission means this worker cannot maintain a pool.
             * Leave real application lines independent of that pool. */
            return;
        }
    }

    preconnectclient_spare_t *spare   = memoryAllocate(sizeof(*spare));
    line_t                   *carrier = lineCreateForTunnel(t, wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(carrier), IP_PROTO_TCP);

    *spare = (preconnectclient_spare_t) {.t = t, .carrier = carrier};
    list_init(&spare->ready_entry);
    list_add(&spare->owned_entry, &pool->owned_spares);
    preconnectclientLinestateInitialize(lineGetState(carrier, t), spare);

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

    if (! tunnelRunRoot(t, carrier, openCarrier, spare))
        tunnelFailLine(t, carrier);
}
