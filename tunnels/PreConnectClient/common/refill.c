#include "structure.h"

#include "loggers/network_logger.h"

static void preconnectclientOpenSpareMessageCleanup(void *arg1, void *arg2, void *arg3,
                                                    worker_message_cancel_reason_e reason)
{
    discard arg3;

    tunnel_t                  *t   = arg1;
    preconnectclient_tstate_t *ts  = tunnelGetState(t);
    const wid_t                wid = (wid_t) (uintptr_t) arg2;
    /* Only the owner posts an opening reservation. Synchronous refusal
     * and cancellation at worker quiescence both run on that owner. */
    assert(currentThreadOwnsWorker(wid));
    assert(ts->workers[wid].connecting_count > 0);
    ts->workers[wid].connecting_count--;
    if (reason == kWorkerMessageCancelEnqueueFailure)
    {
        LOGW("PreConnectClient: could not schedule a spare open on worker %u", (unsigned int) wid);
    }
}

static void preconnectclientOpenSpareMessageReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t *worker = worker_arg;
    discard   arg2;
    discard   arg3;

    tunnel_t                       *t    = arg1;
    preconnectclient_tstate_t      *ts   = tunnelGetState(t);
    const wid_t                     wid  = worker->wid;
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];

    /* Finish on the first spare may still be queued behind this batch.
     * Return this reservation once. Already-open connections stay live. */
    if (pool->failure_streak != 0 || tunnelFeedbackPending(&pool->open_feedback))
    {
        assert(pool->connecting_count > 0);
        pool->connecting_count--;
        preconnectclientRefill(t, wid);
        return;
    }
    preconnectclientOpenSpare(t, wid);
}

static uint32_t preconnectclientRetryDelayMs(const preconnectclient_worker_pool_t *pool)
{
    assert(pool->failure_streak != 0);

    uint32_t       delay = kPreConnectClientRetryBaseMs;
    const uint32_t steps = pool->failure_streak - 1U;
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

    preconnectclient_tstate_t      *ts   = tunnelGetState(t);
    const wid_t                     wid  = getLoopWorkerWID(weventGetLoop(timer));
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    assert(pool->retry_timer == timer);
    /* The loop reclaims this one-shot. The trial owns the reservation. */
    pool->retry_timer = NULL;
    weventSetUserData(timer, NULL);

    if (pool->failure_streak == 0 || pool->connecting_count != 0 || pool->ready_count >= ts->minimum_unused)
    {
        preconnectclientRefill(t, wid);
        return;
    }

    pool->connecting_count++;
    preconnectclientOpenSpare(t, wid);
}

/* Healthy workers reserve only a bounded window of opens. Each Est or
 * retirement replenishes it. Recovery waits for existing reservations to
 * settle, then owns either one delayed trial or one connecting trial. */
void preconnectclientRefill(tunnel_t *t, wid_t wid)
{
    preconnectclient_tstate_t      *ts   = tunnelGetState(t);
    preconnectclient_worker_pool_t *pool = &ts->workers[wid];
    assert(currentThreadOwnsWorker(wid));

    wloop_t *loop = getWorkerLoop(wid);
    if (wloopIsQuiescing(loop) || tunnelFeedbackPending(&pool->open_feedback))
        return;

    if (pool->failure_streak != 0)
    {
        if (pool->retry_timer != NULL || pool->connecting_count != 0 || pool->ready_count >= ts->minimum_unused)
        {
            return;
        }
        /* The exact deadline is monotonic and is never reset by pool misses. */
        const uint32_t delay = preconnectclientRetryDelayMs(pool);
        pool->retry_timer    = wtimerAddDeadline(loop, preconnectclientRetryTimerFired, delay);
        if (UNLIKELY(pool->retry_timer == NULL))
        {
            /* Timer admission is closed. No reservation was made. */
            return;
        }
        weventSetUserData(pool->retry_timer, t);
        LOGD("PreConnectClient (%s): worker %u retry scheduled in %u ms",
             t->node != NULL ? t->node->name : "",
             (unsigned int) wid,
             (unsigned int) delay);
        return;
    }

    assert(pool->retry_timer == NULL);
    while (pool->connecting_count < kPreConnectClientMaxOpening &&
           pool->ready_count + pool->connecting_count < ts->minimum_unused)
    {
        pool->connecting_count++;
        if (UNLIKELY(sendWorkerMessageForceQueueWithCleanup(wid,
                                                            preconnectclientOpenSpareMessageReceived,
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

static void preconnectclientRefillMessageReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t *worker = worker_arg;
    discard   arg2;
    discard   arg3;
    preconnectclientRefill((tunnel_t *) arg1, worker->wid);
}

void preconnectclientRequestRefillOnWorker(tunnel_t *t, wid_t wid)
{
    if (sendWorkerMessageForceQueueWithCleanup(wid, preconnectclientRefillMessageReceived, NULL, t, NULL, NULL) !=
        kWorkerMessageSubmitAccepted)
    {
        LOGD("PreConnectClient: initial spare opens were not scheduled on worker %u", (unsigned int) wid);
    }
}
