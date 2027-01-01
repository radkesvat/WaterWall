#include "worker_messages.h"
#include "wloop_internal.h"
#include "worker_message_batch.h"
#include "worker_messages_internal.h"

#include "global_state.h"
#include "line_task_internal.h"
#include "list.h"
#include "wmutex.h"

#include "loggers/internal_logger.h"

enum
{
    kWorkerMessageInitialQueueSlotsSmall = 512,
    kWorkerMessageInitialQueueSlotsLarge = 2048,
};

/* Ordinary messages live by value in the target worker's FIFO. Delayed
 * messages need a stable address because their timer stores it in userdata. */
typedef struct queued_worker_msg_s
{
    worker_msg_t                 base;
    WorkerMessageCleanupCallback cleanup;
} queued_worker_msg_t;

typedef struct timed_worker_msg_s
{
    queued_worker_msg_t task;
    wtimer_t           *timer;
    struct list_node    timed_node;
} timed_worker_msg_t;

/* This union is the allocation geometry of GSTATE.masterpool_messages. Every
 * pooled record shape is named here, so line-task growth cannot silently rely
 * on spare bytes in the timed record. */
typedef union worker_message_pool_record_u {
    timed_worker_msg_t timed;
    line_task_msg_t    line_task;
} worker_message_pool_record_t;

#define i_type worker_msg_fifo_t
#define i_key  queued_worker_msg_t
#define i_opt  c_no_clone
#include "stc/queue.h"

struct worker_message_queue_s
{
    worker_msg_fifo_t queued;
    struct list_head  timed;
    /* Owner-local continuation used when the successor wake cannot be posted. */
    wloop_deferred_t drain_retry;
    /* A queued, running or deferred drain covers new posts even while the
     * FIFO is empty. Protected by worker_t::control_mutex. */
    bool drain_pending;
};

static void workerMessageReceived(wevent_t *ev);

#ifdef WW_WORKER_MESSAGE_TEST_SEAM
static thread_local worker_message_enqueue_test_failure_e g_worker_message_enqueue_failure;
static atomic_bool                                        g_worker_message_request_timer_install_quiesce;

size_t workerMessagesTestQueueCapacity(worker_t *worker)
{
    assert(worker != NULL);
    mutexLock(&worker->control_mutex);
    assert(worker->message_queue != NULL);
    const size_t capacity = (size_t) worker_msg_fifo_t_capacity(&worker->message_queue->queued);
    mutexUnlock(&worker->control_mutex);
    return capacity;
}

void workerMessagesEnqueueTestSetFailure(worker_message_enqueue_test_failure_e failure)
{
    g_worker_message_enqueue_failure = failure;
}

void workerMessagesTimerInstallTestRequestQuiesce(void)
{
    atomicStoreExplicit(&g_worker_message_request_timer_install_quiesce, true, memory_order_release);
}

static bool workerMessagesEnqueueTestRefuse(worker_message_enqueue_test_failure_e failure)
{
    if (g_worker_message_enqueue_failure != failure)
    {
        return false;
    }
    g_worker_message_enqueue_failure = kWorkerMessageEnqueueFailNone;
    return true;
}

static bool workerMessagesTimerInstallTestShouldRequestQuiesce(void)
{
    return atomicExchangeExplicit(&g_worker_message_request_timer_install_quiesce, false, memory_order_acq_rel);
}
#else
static bool workerMessagesEnqueueTestRefuse(int failure)
{
    discard failure;
    return false;
}
#endif

/* GSTATE.masterpool_messages stores the explicit record union above. */
static master_pool_item_t *allocWorkerMessage(void *userdata)
{
    discard userdata;
    return memoryAllocate(sizeof(worker_message_pool_record_t));
}

void *workerMessagePoolAcquire(size_t record_size)
{
    if (UNLIKELY(record_size == 0 || record_size > sizeof(worker_message_pool_record_t)))
    {
        LOGF("worker message pooled record size %zu exceeds capacity %zu",
             record_size,
             sizeof(worker_message_pool_record_t));
        abortProgramNow(1);
    }

    worker_t *worker = tryGetCurrentWorker();
    if (worker != NULL && worker->message_pool != NULL)
    {
        return genericpoolGetItem(worker->message_pool);
    }

    void *record;
    masterpoolRecordCheckout(GSTATE.masterpool_messages);
    masterpoolGetItems(GSTATE.masterpool_messages, &record, 1, NULL);
    return record;
}

void workerMessagePoolRelease(void *record)
{
    assert(record != NULL);
    /* Records have one fixed geometry and may migrate between local caches.
     * Never retain or access the allocating worker's pool: it may already
     * have been destroyed when another worker or a foreign thread settles. */
    worker_t *worker = tryGetCurrentWorker();
    if (worker != NULL && worker->message_pool != NULL)
    {
        genericpoolReuseItem(worker->message_pool, record);
        return;
    }

    masterpoolReuseItems(GSTATE.masterpool_messages, &record, 1);
    masterpoolRecordReturn(GSTATE.masterpool_messages);
}

static void destroyWorkerMessage(master_pool_item_t *item)
{
    memoryFree(item);
}

typedef struct
{
    const queued_worker_msg_t     *msg;
    worker_message_cancel_reason_e reason;
} worker_cancel_t;

static void invokeCancellation(void *context)
{
    const worker_cancel_t     *cancel = context;
    const queued_worker_msg_t *msg    = cancel->msg;
    msg->cleanup(msg->base.arg1, msg->base.arg2, msg->base.arg3, cancel->reason);
}

static void cancelMessage(const queued_worker_msg_t *msg, worker_message_cancel_reason_e reason)
{
    if (msg->cleanup == NULL)
        return;

    /* Synchronous refusal can run on a different worker, with its own
     * stack and socket obligations. It cannot borrow the target's loop. */
    worker_cancel_t cancel = {msg, reason};
    worker_t       *caller = tryGetCurrentWorker();
    if (caller != NULL && caller->loop != NULL)
        wloopInvokeControlCallback(caller->loop, invokeCancellation, &cancel);
    else
        invokeCancellation(&cancel);
}

static worker_message_submit_result_e refuseMessage(const queued_worker_msg_t *msg, bool retain_on_refusal,
                                                    worker_message_cancel_reason_e reason)
{
    if (retain_on_refusal)
        return kWorkerMessageSubmitRejectedCallerRetains;
    cancelMessage(msg, reason);
    return kWorkerMessageSubmitRejectedCleanupRan;
}

static void releaseTimedWorkerMessage(timed_worker_msg_t *msg)
{
    assert(list_empty(&msg->timed_node));
    assert(msg->timer == NULL);
    workerMessagePoolRelease(msg);
}

static void cleanupTimedWorkerMessage(timed_worker_msg_t *msg, worker_message_cancel_reason_e reason)
{
    const queued_worker_msg_t task = msg->task;
    releaseTimedWorkerMessage(msg);
    cancelMessage(&task, reason);
}

static void cleanupQueuedTimedWorkerMessage(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard arg2;
    discard arg3;
    cleanupTimedWorkerMessage(arg1, reason);
}

static void workerTimedMessageUnlinkLocked(timed_worker_msg_t *msg)
{
    if (UNLIKELY(list_empty(&msg->timed_node)))
    {
        LOGF("worker message timed record was not linked during settlement");
        abortProgramNow(1);
    }

    list_del_init(&msg->timed_node);
    msg->timer = NULL;
}

static bool workerMessagePostWakeup(wloop_t *loop)
{
    wevent_t ev = {.cb = workerMessageReceived};
    return wloopPostEvent(loop, &ev);
}

static void workerMessageDrainQueue(worker_t *worker);

static void workerMessageDrainRetry(void *context)
{
    workerMessageDrainQueue(context);
}

static void workerMessageCancelDrainRetry(worker_message_queue_t *queue)
{
    if (queue->drain_retry.loop != NULL)
    {
        const bool canceled = wloopDeferCancel(queue->drain_retry.loop, &queue->drain_retry);
        assert(canceled);
        discard canceled;
    }
}

static void workerMessageDrainQueue(worker_t *worker)
{
    assert(currentThreadOwnsWorker(worker->wid));

    /* Every message captured in this turn will run. Only the FIFO suffix
     * can still be canceled at the next shutdown checkpoint. */
    worker_msg_t batch[kWorkerMessageDrainBatchSize];
    size_t       batch_count = 0;

    mutexLock(&worker->control_mutex);
    worker_message_queue_t *queue = worker->message_queue;
    wloop_t                *loop  = worker->loop;
    if (UNLIKELY(queue == NULL || loop == NULL))
    {
        mutexUnlock(&worker->control_mutex);
        return;
    }
    while (batch_count < ARRAY_SIZE(batch) && ! worker_msg_fifo_t_is_empty(&queue->queued))
    {
        batch[batch_count++] = worker_msg_fifo_t_pull(&queue->queued).base;
    }
    if (batch_count == 0)
    {
        queue->drain_pending = false;
        mutexUnlock(&worker->control_mutex);
        return;
    }
    /* Keep drain_pending set until this bounded snapshot finishes. New
     * submissions belong to a successor turn and cannot extend this batch. */
    mutexUnlock(&worker->control_mutex);

    for (size_t i = 0; i < batch_count; ++i)
    {
        batch[i].callback(worker, batch[i].arg1, batch[i].arg2, batch[i].arg3);
    }

    mutexLock(&worker->control_mutex);
    if (UNLIKELY(worker->message_queue != queue || worker->loop != loop))
    {
        mutexUnlock(&worker->control_mutex);
        return;
    }
    if (worker_msg_fifo_t_is_empty(&queue->queued))
    {
        queue->drain_pending = false;
        mutexUnlock(&worker->control_mutex);
        return;
    }

    /* The successor normally joins the loop's custom-event tail. A failed
     * wake uses an owner-local next-turn continuation, so accepted ownership
     * remains in the queue without preventing the next stop checkpoint. */
    if (! workerMessagePostWakeup(loop) &&
        UNLIKELY(! wloopDefer(loop, &queue->drain_retry, workerMessageDrainRetry, worker)))
    {
        mutexUnlock(&worker->control_mutex);
        LOGF("worker message drain could not preserve its next-turn continuation");
        abortProgramNow(1);
    }
    mutexUnlock(&worker->control_mutex);
}

void workerMessagesCloseAdmissionLocked(worker_t *worker)
{
    assert(worker != NULL);
    atomicStoreExplicit(&worker->message_admission_open, false, memory_order_relaxed);
}

void workerMessagesCloseAdmission(worker_t *worker)
{
    if (worker == NULL)
    {
        return;
    }

    mutexLock(&worker->control_mutex);
    workerMessagesCloseAdmissionLocked(worker);
    mutexUnlock(&worker->control_mutex);
}

static void workerMessageReceived(wevent_t *ev)
{
    /* The wakeup event was posted to exactly one worker loop, so that loop is
     * the authoritative owner; never re-read TLS to choose a target. */
    wid_t wid = (wid_t) wloopGetWID(weventGetLoop(ev));
    assert(currentThreadOwnsWorker(wid));
    workerMessageDrainQueue(getWorker(wid));
}

void workerMessagesInstallMasterPoolCallbacks(master_pool_t *pool)
{
    masterpoolInstallCallBacks(pool, allocWorkerMessage, destroyWorkerMessage);
}

void workerMessagesInit(worker_t *worker)
{
    assert(worker != NULL);
    assert(worker->message_queue == NULL);
    workerMessagesCloseAdmissionLocked(worker);

    const uint32_t initial_slots = RAM_PROFILE >= kRamProfileL1Memory ? kWorkerMessageInitialQueueSlotsLarge
                                                                      : kWorkerMessageInitialQueueSlotsSmall;
    /* STC rounds capacity + 1 up to a power of two and keeps one slot empty.
     * Reserve usable entries, independently of the callback drain batch size. */
    worker_message_queue_t *queue = memoryAllocate(sizeof(*queue));
    *queue = (worker_message_queue_t) {.queued = worker_msg_fifo_t_with_capacity(initial_slots - 1)};
    list_init(&queue->timed);
    worker->message_queue = queue;
}

bool workerMessagesOpenAdmission(worker_t *worker)
{
    if (worker == NULL)
    {
        return false;
    }

    mutexLock(&worker->control_mutex);
    const bool ready = worker->loop != NULL && worker->message_queue != NULL &&
                       (worker->loop->message_owner == NULL || worker->loop->message_owner == worker) &&
                       ! wloopIsQuiescing(worker->loop) &&
                       ! atomicLoadExplicit(&worker->teardown_started, memory_order_relaxed) &&
                       atomicLoadExplicit(&worker->lifecycle, memory_order_relaxed) ==
                           (w_atomic_int_value_t) kWorkerLifecycleInitialized &&
                       ! atomicLoadExplicit(&worker->message_admission_open, memory_order_relaxed);
    if (! ready)
    {
        mutexUnlock(&worker->control_mutex);
        return false;
    }
    worker->loop->message_owner = worker;
    atomicStoreExplicit(&worker->message_admission_open, true, memory_order_relaxed);
    mutexUnlock(&worker->control_mutex);
    return true;
}

void workerMessagesCloseAdmissionAndDetach(worker_t *worker, wloop_t **loop, worker_message_queue_t **queue)
{
    assert(worker != NULL);
    assert(loop != NULL);
    assert(queue != NULL);

    mutexLock(&worker->control_mutex);
    workerMessagesCloseAdmissionLocked(worker);
    if (worker->message_queue != NULL)
    {
        workerMessageCancelDrainRetry(worker->message_queue);
    }
    *loop  = worker->loop;
    *queue = worker->message_queue;
    if (*loop != NULL)
    {
        (*loop)->message_owner = NULL;
        (*loop)->on_boundary   = NULL;
    }
    worker->loop          = NULL;
    worker->message_queue = NULL;
    mutexUnlock(&worker->control_mutex);
}

static void workerMessagesTakePending(worker_message_queue_t *queue, worker_msg_fifo_t *queued, struct list_head *timed)
{
    assert(queue != NULL);
    assert(queued != NULL);
    assert(timed != NULL);

    workerMessageCancelDrainRetry(queue);
    *queued = worker_msg_fifo_t_move(&queue->queued);
    list_splice_init(&queue->timed, timed);
    queue->drain_pending = false;
}

static void workerMessagesCleanupCollections(worker_msg_fifo_t *queued, struct list_head *timed,
                                             worker_message_cancel_reason_e reason)
{
    while (! worker_msg_fifo_t_is_empty(queued))
    {
        queued_worker_msg_t msg = worker_msg_fifo_t_pull(queued);
        cancelMessage(&msg, reason);
    }
    worker_msg_fifo_t_drop(queued);

    while (! list_empty(timed))
    {
        struct list_node   *node = timed->next;
        timed_worker_msg_t *msg  = container_of(node, timed_worker_msg_t, timed_node);
        list_del_init(node);

        wtimerDeleteAndClear(&msg->timer);
        cleanupTimedWorkerMessage(msg, reason);
    }
}

void workerMessagesCleanupPendingDetached(worker_message_queue_t *queue, worker_message_cancel_reason_e reason)
{
    if (queue == NULL)
    {
        return;
    }

    /* The caller owns a detached queue exclusively: admission has closed and
     * no producer can still retain a pointer to this queue. */
    worker_msg_fifo_t queued = worker_msg_fifo_t_init();
    struct list_head  timed;
    list_init(&timed);
    workerMessagesTakePending(queue, &queued, &timed);
    workerMessagesCleanupCollections(&queued, &timed, reason);
}

void workerMessagesCleanupPending(worker_t *worker)
{
    assert(worker != NULL);

    worker_msg_fifo_t queued = worker_msg_fifo_t_init();
    struct list_head  timed;
    list_init(&timed);

    mutexLock(&worker->control_mutex);
    worker_message_queue_t *queue = worker->message_queue;
    if (queue != NULL)
    {
        workerMessagesTakePending(queue, &queued, &timed);
    }
    mutexUnlock(&worker->control_mutex);

    workerMessagesCleanupCollections(&queued, &timed, kWorkerMessageCancelQuiesced);
}

void workerMessagesDestroyDetached(worker_message_queue_t *queue)
{
    if (queue == NULL)
    {
        return;
    }

    workerMessagesCleanupPendingDetached(queue, kWorkerMessageCancelTeardown);
    assert(worker_msg_fifo_t_is_empty(&queue->queued) && list_empty(&queue->timed));
    memoryFree(queue);
}

void workerMessagesDestroy(worker_t *worker)
{
    assert(worker != NULL);

    wloop_t                *loop  = NULL;
    worker_message_queue_t *queue = NULL;
    workerMessagesCloseAdmissionAndDetach(worker, &loop, &queue);
    /* Test fixtures own and destroy their local loop separately. Production
     * teardown consumes both values through workerPerformTeardown(). */
    discard loop;
    workerMessagesDestroyDetached(queue);
}

void sendWorkerMessage(wid_t wid, WorkerMessageCallback cb, void *arg1, void *arg2, void *arg3)
{
    sendWorkerMessageWithCleanup(wid, cb, NULL, arg1, arg2, arg3);
}

void sendWorkerMessageWithCleanup(wid_t wid, WorkerMessageCallback cb, WorkerMessageCleanupCallback cleanup, void *arg1,
                                  void *arg2, void *arg3)
{
    worker_t *worker = tryGetCurrentWorker();
    if (worker != NULL && worker->wid == wid && wloopCurrentThreadInNormalCallback(worker->loop))
    {
        cb(worker, arg1, arg2, arg3);
        return;
    }

    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(wid, cb, cleanup, arg1, arg2, arg3);
    discard result;
}

void sendWorkerMessageForceQueueBestEffort(wid_t wid, WorkerMessageCallback cb, void *arg1, void *arg2, void *arg3)
{
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(wid, cb, NULL, arg1, arg2, arg3);
    discard result;
}

void sendWorkerMessageForceQueueBestEffortWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                      WorkerMessageCleanupCallback cleanup, void *arg1, void *arg2,
                                                      void *arg3)
{
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueWithCleanup(wid, cb, cleanup, arg1, arg2, arg3);
    discard result;
}

static bool workerMessageAdmissionOpenLocked(const worker_t *worker)
{
    return atomicLoadExplicit(&worker->message_admission_open, memory_order_relaxed) && worker->loop != NULL &&
           worker->message_queue != NULL;
}

static bool enqueueWorkerMessageLocked(worker_t *worker, const queued_worker_msg_t *msg)
{
    worker_message_queue_t *queue = worker->message_queue;
    /* STC grows a full ring to the next power of two and keeps one empty slot.
     * Bound the rounded storage before its signed count/byte arithmetic. */
    const size_t maximum_entries = (size_t) PTRDIFF_MAX / (2U * sizeof(*msg));
    if (UNLIKELY((size_t) worker_msg_fifo_t_size(&queue->queued) >= maximum_entries))
        return false;

    /* Post the first wake before committing ownership. The loop never calls
     * the receiver inline, and a concurrent drain needs control_mutex before
     * it can see the FIFO. With valid geometry the append cannot refuse. */
    if (! queue->drain_pending)
    {
        if (UNLIKELY(workerMessagesEnqueueTestRefuse(kWorkerMessageEnqueueFailWakeupPost) ||
                     ! workerMessagePostWakeup(worker->loop)))
            return false;
        queue->drain_pending = true;
    }

#ifdef WW_WORKER_MESSAGE_TEST_SEAM
    workerMessageEnqueueTestSeam(worker, kWorkerMessageEnqueueBeforeEnqueue);
#endif
    queued_worker_msg_t *queued = worker_msg_fifo_t_push(&queue->queued, *msg);
    assert(queued != NULL);
    discard queued;
    return true;
}

static worker_message_submit_result_e enqueueWorkerMessage(worker_t *worker, const queued_worker_msg_t *msg,
                                                           bool retain_on_refusal)
{
#ifdef WW_WORKER_MESSAGE_TEST_SEAM
    workerMessageEnqueueTestSeam(worker, kWorkerMessageEnqueueBeforeLifetimeLock);
#endif
    mutexLock(&worker->control_mutex);
    const bool open   = workerMessageAdmissionOpenLocked(worker);
    const bool queued = open && enqueueWorkerMessageLocked(worker, msg);
    mutexUnlock(&worker->control_mutex);

    if (LIKELY(queued))
        return kWorkerMessageSubmitAccepted;
    return refuseMessage(
        msg, retain_on_refusal, open ? kWorkerMessageCancelEnqueueFailure : kWorkerMessageCancelAdmissionClosed);
}

static void runTimedTask(wtimer_t *timer)
{
    timed_worker_msg_t *timed_msg = weventGetUserdata(timer);
    assert(timed_msg != NULL && timed_msg->timer == timer);

    wloop_t    *loop      = weventGetLoop(timer);
    const wid_t owner_wid = (wid_t) wloopGetWID(loop);
    assert(currentThreadOwnsWorker(owner_wid));
    worker_t *worker = getWorker(owner_wid);

#ifdef WW_WORKER_MESSAGE_TEST_SEAM
    workerMessageTimedDispatchTestSeam(worker);
#endif
    mutexLock(&worker->control_mutex);
    worker_message_queue_t *queue = worker->message_queue;
    if (UNLIKELY(queue == NULL || worker->loop != loop))
    {
        mutexUnlock(&worker->control_mutex);
        LOGF("runTimedTask: worker message queue detached during deadline completion");
        abortProgramNow(1);
    }
    workerTimedMessageUnlinkLocked(timed_msg);
    mutexUnlock(&worker->control_mutex);

    /* Dispatch already owns reclamation of this expired one-shot. Detach
     * the pooled message before the callback can schedule another task. */
    weventSetUserData(timer, NULL);
    const worker_msg_t task = timed_msg->task.base;
    releaseTimedWorkerMessage(timed_msg);
    task.callback(worker, task.arg1, task.arg2, task.arg3);
}

static bool armTimedTask(worker_t *worker, timed_worker_msg_t *msg, uint32_t delay_ms)
{
    assert(currentThreadOwnsWorker(worker->wid));
    assert(delay_ms > 0 && msg->timer == NULL && list_empty(&msg->timed_node));

    /* Admission and installation share the lock with queue detachment. */
    mutexLock(&worker->control_mutex);
    if (workerMessageAdmissionOpenLocked(worker))
    {
#ifdef WW_WORKER_MESSAGE_TEST_SEAM
        if (workerMessagesTimerInstallTestShouldRequestQuiesce())
            discard wloopRequestQuiesce(worker->loop);
#endif
        msg->timer = wtimerAddDeadline(worker->loop, runTimedTask, delay_ms);
    }

    const bool armed = msg->timer != NULL;
    if (armed)
    {
        weventSetUserData(msg->timer, msg);
        list_add_tail(&msg->timed_node, &worker->message_queue->timed);
    }
    mutexUnlock(&worker->control_mutex);
    return armed;
}

static void setupTimedTask(void *worker, void *arg1, void *arg2, void *arg3)
{
    timed_worker_msg_t *msg      = arg1;
    const uint32_t      delay_ms = (uint32_t) (uintptr_t) arg2;
    discard             arg3;

    /* Once the foreign setup post succeeds, the worker owns cancellation
     * even if the caller selected retention on refusal. */
    if (! armTimedTask(worker, msg, delay_ms))
        cleanupTimedWorkerMessage(msg, kWorkerMessageCancelAdmissionClosed);
}

static worker_message_submit_result_e submitWorkerMessage(wid_t wid, WorkerMessageCallback cb,
                                                          WorkerMessageCleanupCallback cleanup, uint32_t delay_ms,
                                                          void *arg1, void *arg2, void *arg3, bool retain_on_refusal)
{
    const queued_worker_msg_t task = {
        .base    = {.callback = cb, .arg1 = arg1, .arg2 = arg2, .arg3 = arg3},
        .cleanup = cleanup,
    };
    if (UNLIKELY(! workerWIDIsRegistered(wid)))
    {
        LOGE("worker message dropped: target WID %d is not an ordinary event worker (posted from worker %d, tid %llu)",
             workerWIDForLog(wid),
             workerWIDForLog(getWID()),
             (unsigned long long) getTID());
        return refuseMessage(&task, retain_on_refusal, kWorkerMessageCancelTargetUnavailable);
    }

    worker_t *worker = getWorker(wid);
    if (UNLIKELY(! atomicLoadExplicit(&worker->message_admission_open, memory_order_relaxed)))
        return refuseMessage(&task, retain_on_refusal, kWorkerMessageCancelAdmissionClosed);

    if (delay_ms == 0)
        return enqueueWorkerMessage(worker, &task, retain_on_refusal);

    timed_worker_msg_t *msg = workerMessagePoolAcquire(sizeof(*msg));
    *msg                    = (timed_worker_msg_t) {.task = task};
    list_init(&msg->timed_node);
    if (currentThreadOwnsWorker(wid))
    {
        if (armTimedTask(worker, msg, delay_ms))
            return kWorkerMessageSubmitAccepted;
        releaseTimedWorkerMessage(msg);
        return refuseMessage(&task, retain_on_refusal, kWorkerMessageCancelAdmissionClosed);
    }

    /* Only the owner arms the deadline. The FIFO carries a setup callback
     * around the same stable record that will become the timer's userdata. */
    const queued_worker_msg_t setup = {
        .base    = {.callback = setupTimedTask, .arg1 = msg, .arg2 = (void *) (uintptr_t) delay_ms},
        .cleanup = cleanupQueuedTimedWorkerMessage,
    };
    const worker_message_submit_result_e result = enqueueWorkerMessage(worker, &setup, retain_on_refusal);
    if (result == kWorkerMessageSubmitRejectedCallerRetains)
        releaseTimedWorkerMessage(msg);
    return result;
}

worker_message_submit_result_e sendWorkerMessageForceQueueWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                                      WorkerMessageCleanupCallback cleanup, void *arg1,
                                                                      void *arg2, void *arg3)
{
    return submitWorkerMessage(wid, cb, cleanup, 0, arg1, arg2, arg3, false);
}

worker_message_submit_result_e sendWorkerMessageForceQueueRetainOnRefusal(wid_t wid, WorkerMessageCallback cb,
                                                                          WorkerMessageCleanupCallback cleanup,
                                                                          void *arg1, void *arg2, void *arg3)
{
    return submitWorkerMessage(wid, cb, cleanup, 0, arg1, arg2, arg3, true);
}

void sendWorkerMessageTimed(wid_t wid, WorkerMessageCallback cb, uint32_t delay_ms, void *arg1, void *arg2, void *arg3)
{
    const worker_message_submit_result_e result =
        sendWorkerMessageTimedWithCleanup(wid, cb, NULL, delay_ms, arg1, arg2, arg3);
    discard result;
}

worker_message_submit_result_e sendWorkerMessageTimedWithCleanup(wid_t wid, WorkerMessageCallback cb,
                                                                 WorkerMessageCleanupCallback cleanup,
                                                                 uint32_t delay_ms, void *arg1, void *arg2, void *arg3)
{
    return submitWorkerMessage(wid, cb, cleanup, delay_ms, arg1, arg2, arg3, false);
}

worker_message_submit_result_e sendWorkerMessageTimedRetainOnRefusal(wid_t wid, WorkerMessageCallback cb,
                                                                     WorkerMessageCleanupCallback cleanup,
                                                                     uint32_t delay_ms, void *arg1, void *arg2,
                                                                     void *arg3)
{
    return submitWorkerMessage(wid, cb, cleanup, delay_ms, arg1, arg2, arg3, true);
}
