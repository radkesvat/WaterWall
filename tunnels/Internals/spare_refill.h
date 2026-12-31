#pragma once

#include "spare_refill_state.h"

#include "loggers/network_logger.h"

static inline void spareRetryTimerFired(wtimer_t *timer)
{
    spare_refill_t *refill = weventGetUserdata(timer);
    assert(refill->retry_timer == timer && refill->retry_base_ms && ! refill->connecting_count);
    // Transfer this one-shot to a single trial before entering the node.
    refill->retry_timer = NULL;
    weventSetUserData(timer, NULL);
    ++refill->connecting_count;
    refill->open(refill->owner, getLoopWorkerWID(weventGetLoop(timer)));
}

/* The caller has a vacancy. Wait for all prior reservations to settle.
 * Further failures can change the next delay but never move an armed deadline. */
static inline void spareScheduleRetry(spare_refill_t *refill, wloop_t *loop)
{
    if (refill->retry_timer || refill->connecting_count)
        return;

    const uint32_t base  = refill->retry_base_ms;
    const uint32_t delay = fastRandJittered32(base, base / 4U);
    refill->retry_timer  = wtimerAddDeadline(loop, spareRetryTimerFired, delay);
    if (! refill->retry_timer)
        return; // Timer admission closed. No opening was reserved.
    weventSetUserData(refill->retry_timer, refill);
    const node_t *node = tunnelGetNode(refill->owner);
    LOGD("%s (%s): worker %u retry scheduled in %u ms",
         node->type,
         node->name ? node->name : "",
         (unsigned) getLoopWorkerWID(loop),
         (unsigned) delay);
}

static inline void spareOpenCanceled(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard     arg3;
    const wid_t wid = (wid_t) (uintptr_t) arg2;
    // Refusal is synchronous on the sender. Worker quiescence cancels
    // admitted opens on that same worker before it drains its lines.
    if (UNLIKELY(! currentThreadOwnsWorker(wid)))
    {
        LOGF("Spare opening reservation canceled outside worker %u", (unsigned) wid);
        abortProgramNow(1);
    }
    spare_refill_t *refill = arg1;
    spareReleaseOpening(refill);
    refill->report_refusal(wid, reason);
}

static inline void spareOpenReceived(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard         arg2;
    discard         arg3;
    worker_t       *worker = worker_arg;
    spare_refill_t *refill = arg1;
    if (refill->retry_base_ms)
    {
        // A failure arrived after this reservation was queued. Returning
        // it leaves a vacancy even if every other open succeeded.
        spareReleaseOpening(refill);
        spareScheduleRetry(refill, worker->loop);
        return;
    }
    refill->open(refill->owner, worker->wid);
}

static inline void spareRefill(spare_refill_t *refill, wid_t wid, uint32_t target)
{
    assert(currentThreadOwnsWorker(wid));
    wloop_t *loop = getWorkerLoop(wid);
    if (wloopIsQuiescing(loop) || refill->unused_count + refill->connecting_count >= target)
        return;
    if (refill->retry_base_ms)
    {
        spareScheduleRetry(refill, loop);
        return;
    }

    assert(! refill->retry_timer);
    while (refill->connecting_count < kSpareMaxOpening && refill->unused_count + refill->connecting_count < target)
    {
        ++refill->connecting_count;
        if (sendWorkerMessageForceQueueWithCleanup(
                wid, spareOpenReceived, spareOpenCanceled, refill, (void *) (uintptr_t) wid, NULL) !=
            kWorkerMessageSubmitAccepted)
            return; // Cleanup already returned this reservation.
    }
}
