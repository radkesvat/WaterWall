#include "structure.h"

#include "loggers/network_logger.h"

static preconnectclient_thread_box_t *preconnectclientSpareBox(preconnectclient_spare_t *spare)
{
    preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
    return &ts->threadlocal_pool[lineGetWID(spare->u)];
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

    preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
    spare->idle_handle            = NULL;
    if (! idletableRemoveIdleItemByHash(lineGetWID(spare->u), ts->unused_spares, (hash_t) (uintptr_t) spare))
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

void preconnectclientOnUnusedSpareExpire(idle_item_t *item)
{
    preconnectclient_spare_t      *spare = item->userdata;
    preconnectclient_thread_box_t *box   = preconnectclientSpareBox(spare);
    assert(spare->idle_handle == item);
    assert(spare->phase != kPreConnectClientSpareActive);

    spare->idle_handle = NULL;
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
        preconnectclient_tstate_t *ts = tunnelGetState(spare->t);
        if (! atomicLoadRelaxed(&ts->stopping))
        {
            box->failure_streak = 0;
        }
    }
    preconnectclientCloseSpare(spare, kPreConnectClientCloseInternal);
}

void preconnectclientMarkReady(preconnectclient_spare_t *spare)
{
    preconnectclient_thread_box_t *box = preconnectclientSpareBox(spare);
    assert(spare->phase == kPreConnectClientSpareConnecting);
    assert(box->connecting_count > 0);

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
    box->failure_streak = 0;

refill:
    preconnectclientRefill(t, wid);
}

static void preconnectclientOpenSpareMessageCleanup(void *arg1, void *arg2, void *arg3,
                                                    worker_message_cancel_reason_e reason)
{
    discard arg3;
    discard reason;

    tunnel_t                  *t   = arg1;
    preconnectclient_tstate_t *ts  = tunnelGetState(t);
    const wid_t                wid = (wid_t) (uintptr_t) arg2;
    if (workerWIDIsRegistered(wid) && ts->threadlocal_pool[wid].connecting_count > 0)
    {
        ts->threadlocal_pool[wid].connecting_count--;
    }
}

static void preconnectclientOpenSpareMessageReceived(worker_t *worker, void *arg1, void *arg2, void *arg3)
{
    discard arg2;
    discard arg3;

    tunnel_t                      *t   = arg1;
    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    const wid_t                    wid = worker->wid;
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];

    if (atomicLoadRelaxed(&ts->stopping))
    {
        assert(box->connecting_count > 0);
        box->connecting_count--;
        return;
    }

    preconnectclient_spare_t *spare = memoryAllocateZero(sizeof(*spare));
    line_t                   *u     = lineCreate(tunnelchainGetLinePools(tunnelGetChain(t)), wid);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(u), IP_PROTO_TCP);

    *spare = (preconnectclient_spare_t){.t = t, .u = u, .phase = kPreConnectClientSpareConnecting};
    bufferbudgetInit(
        &spare->held_budget,
        (buffer_budget_cost_t){.bytes = kPreConnectClientHeldBytes, .charge = kPreConnectClientHeldCharge});
    bufferqueueInitEmpty(&spare->held);
    bufferqueueAttachBudget(&spare->held, &spare->held_budget);
    preconnectclientLinestateInitialize(lineGetState(u, t), spare);
    preconnectclientRegisterSpare(spare);

    /* Spread renewals so spares opened together do not all expire together. */
    const uint32_t age_ms = ts->unused_timeout_ms - fastRandRange32(0, ts->unused_timeout_ms / 8U);
    spare->idle_handle    = idletableCreateItem(
        ts->unused_spares, (hash_t) (uintptr_t) spare, spare, preconnectclientOnUnusedSpareExpire, wid, age_ms);
    if (UNLIKELY(spare->idle_handle == NULL))
    {
        atomicStoreRelaxed(&ts->stopping, true);
        /* next has not received Init yet, so it must not receive Finish either. */
        preconnectclientCloseSpare(spare, kPreConnectClientCloseFromNext);
        if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
        {
            abortProgramNow(1);
        }
        return;
    }

    tunnelNextUpStreamInit(t, u);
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

/* Runs on the owner worker of @p wid. Keeps ready + connecting at the configured
 * minimum; after a failed open, it reopens one spare at a time, with backoff. */
void preconnectclientRefill(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t     *ts  = tunnelGetState(t);
    preconnectclient_thread_box_t *box = &ts->threadlocal_pool[wid];

    while (! atomicLoadRelaxed(&ts->stopping) && box->ready_count + box->connecting_count < ts->minimum_unused)
    {
        const uint32_t delay_ms = preconnectclientRetryDelayMs(box);
        box->connecting_count++;

        worker_message_submit_result_e result;
        if (delay_ms == 0)
        {
            result =
                sendWorkerMessageForceQueueWithCleanup(wid,
                                                       (WorkerMessageCallback) preconnectclientOpenSpareMessageReceived,
                                                       preconnectclientOpenSpareMessageCleanup,
                                                       t,
                                                       (void *) (uintptr_t) wid,
                                                       NULL);
        }
        else
        {
            result = sendWorkerMessageTimedWithCleanup(wid,
                                                       (WorkerMessageCallback) preconnectclientOpenSpareMessageReceived,
                                                       preconnectclientOpenSpareMessageCleanup,
                                                       delay_ms,
                                                       t,
                                                       (void *) (uintptr_t) wid,
                                                       NULL);
        }

        if (UNLIKELY(result != kWorkerMessageSubmitAccepted))
        {
            /* The cleanup already returned the reservation. Lines arriving with no
             * ready spare request a refill, so the pool recovers without a timer. */
            if (! atomicLoadRelaxed(&ts->stopping))
            {
                LOGW("PreConnectClient: could not schedule a spare open on worker %u", (unsigned int) wid);
            }
            return;
        }
        if (delay_ms != 0)
        {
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
    preconnectclient_tstate_t *ts = tunnelGetState(t);
    if (sendWorkerMessageForceQueueWithCleanup(
            wid, (WorkerMessageCallback) preconnectclientRefillMessageReceived, NULL, t, NULL, NULL) !=
            kWorkerMessageSubmitAccepted &&
        ! atomicLoadRelaxed(&ts->stopping))
    {
        LOGW("PreConnectClient: could not schedule the initial spare opens on worker %u", (unsigned int) wid);
    }
}
