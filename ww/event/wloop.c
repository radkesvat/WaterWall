#include "wloop.h"
#include "ev_memory.h"
#include "iowatcher.h"
#include "loggers/internal_logger.h"
#include "wdef.h"
#include "wevent.h"
#include "wloop_internal.h"
#include "wmath.h"
#include "wsocket.h"
#include "wthread.h"
#include "wtime.h"

#include "global_state.h"
#include "worker.h"
#include "worker_messages.h"

#ifdef EVENT_IOCP
#include "overlapio.h"
#endif

#if defined(OS_UNIX) && HAVE_EVENTFD
#include "sys/eventfd.h"
#endif

#define WLOOP_PAUSE_TIME     10    // ms
#define WLOOP_MAX_BLOCK_TIME 100   // ms
#define WLOOP_STAT_TIMEOUT   60000 // ms

#define IO_ARRAY_INIT_SIZE            1024
#define CUSTOM_EVENT_QUEUE_INIT_SIZE  16
#define CUSTOM_EVENT_DRAIN_BATCH_SIZE 32
#define DEFERRED_DRAIN_BATCH_SIZE     64

#define EVENTFDS_READ_INDEX  0
#define EVENTFDS_WRITE_INDEX 1

static void __widle_del(widle_t *idle);
static void __wtimer_del(wtimer_t *timer);
static void wtimerQuiesce(wtimer_t *timer);
static void wtimerFreeAllocation(wtimer_t *timer);
static void wioReleaseNoCloseNow(wio_t *io);
static void eventFDCloseCB(wio_t *io);

static thread_local wloop_t *normal_callback_loop;
static thread_local unsigned callback_root_depth;
static thread_local bool     processing_events;

static wloop_status_e wloopLoadStatus(const wloop_t *loop)
{
    return (wloop_status_e) atomicLoadExplicit(&loop->status, memory_order_relaxed);
}

static void wloopStoreStatus(wloop_t *loop, wloop_status_e status)
{
    atomicStoreExplicit(&loop->status, (int) status, memory_order_relaxed);
}

bool wloopCurrentThreadInNormalCallback(wloop_t *loop)
{
    return loop != NULL && normal_callback_loop == loop;
}

bool wloopInvokeNormalCallback(wloop_t *loop, wloop_callback_root_cb cb, void *context)
{
    assert(loop != NULL && cb != NULL);

    if (! loop->normal_admission_open)
    {
        return false;
    }

    wloop_t *previous_loop = normal_callback_loop;
    normal_callback_loop   = loop;
    ++callback_root_depth;
    cb(context);
    --callback_root_depth;
    normal_callback_loop = previous_loop;
    return true;
}

void wloopInvokeControlCallback(wloop_t *loop, wloop_callback_root_cb cb, void *context)
{
    assert(loop != NULL && cb != NULL);
    discard loop;

    wloop_t *previous_loop = normal_callback_loop;
    normal_callback_loop   = NULL;
    ++callback_root_depth;
    cb(context);
    --callback_root_depth;
    normal_callback_loop = previous_loop;
}

static void wloopEventCallbackRoot(void *context)
{
    wevent_t *event = context;
    event->cb(event);
}

static bool wloopRunNormalEventCallback(wloop_t *loop, wevent_t *event)
{
    assert(event->loop == loop);
    return wloopInvokeNormalCallback(loop, wloopEventCallbackRoot, event);
}

static void wloopRunControlEventCallback(wloop_t *loop, wevent_t *event)
{
    assert(event->loop == loop);
    wloopInvokeControlCallback(loop, wloopEventCallbackRoot, event);
}

typedef struct wloop_write_callback_context_s
{
    wio_t    *io;
    wwrite_cb cb;
} wloop_write_callback_context_t;

static void wloopWriteCallbackRoot(void *context)
{
    wloop_write_callback_context_t *write_context = context;
    write_context->cb(write_context->io);
}

bool wloopInvokeWriteCallback(wio_t *io, wwrite_cb cb)
{
    assert(io != NULL);
    if (cb == NULL)
    {
        return false;
    }

    wloop_write_callback_context_t context = {.io = io, .cb = cb};
    return wloopInvokeNormalCallback(io->loop, wloopWriteCallbackRoot, &context);
}

static bool wloopNormalDispatchAllowed(wloop_t *loop)
{
    return LIKELY(loop->normal_admission_open && ! atomicLoadExplicit(&loop->stop_requested, memory_order_relaxed));
}

bool wloopIsQuiescing(const wloop_t *loop)
{
    assert(loop != NULL);
    return ! loop->normal_admission_open;
}

static void wloopCloseNormalWork(wloop_t *loop)
{
    // Complete or reject worker-message transactions before closing their raw
    // wake channel, so ordinary quiescence cannot appear as a failed enqueue.
    if (loop->message_owner != NULL)
        workerMessagesCloseAdmission(loop->message_owner);
    mutexLock(&loop->custom_events_mutex);
    loop->normal_admission_open = false;
    mutexUnlock(&loop->custom_events_mutex);
}

void wloopBeginQuiesce(wloop_t *loop)
{
    assert(loop != NULL && ! processing_events && callback_root_depth == 0);
    wloopCloseNormalWork(loop);
}

static void wloopRequireDeferredOwner(const wloop_t *loop, const char *operation)
{
    const bool on_owner = loop->worker_owned
                              ? currentThreadOwnsWorker((wid_t) loop->wid)
                              : atomicLoadExplicit(&loop->deferred_owner_tid, memory_order_relaxed) == getTID();
    if (UNLIKELY(! on_owner))
    {
        LOGF("%s called outside the owner thread (loop wid %ld, caller tid %ld)", operation, loop->wid, getTID());
        abortProgramNow(1);
    }
}

bool wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata)
{
    assert(loop != NULL && item != NULL && run != NULL);
    wloopRequireDeferredOwner(loop, __func__);
    if (! loop->normal_admission_open || item->loop != NULL)
        return false;
    item->loop     = loop;
    item->run      = run;
    item->userdata = userdata;
    list_add_tail(&item->node, &loop->deferred);
    ++loop->nactives;
    return true;
}

static void wloopDeferredUnlink(wloop_t *loop, wloop_deferred_t *item)
{
    assert(item->loop == loop && loop->nactives != 0);
    list_del(&item->node);
    *item = (wloop_deferred_t) {0};
    --loop->nactives;
}

bool wloopDeferCancel(wloop_t *loop, wloop_deferred_t *item)
{
    assert(loop != NULL && item != NULL);
    wloopRequireDeferredOwner(loop, __func__);
    if (item->loop != loop)
        return false;
    wloopDeferredUnlink(loop, item);
    return true;
}

static void wloopDiscardDeferred(wloop_t *loop)
{
    while (! list_empty(&loop->deferred_ready))
        wloopDeferredUnlink(loop, list_first_entry(&loop->deferred_ready, wloop_deferred_t, node));
    while (! list_empty(&loop->deferred))
        wloopDeferredUnlink(loop, list_first_entry(&loop->deferred, wloop_deferred_t, node));
}

static void wloopDeferredCallbackRoot(void *context)
{
    wloop_deferred_t *item     = context;
    WLoopDeferredFn   run      = item->run;
    void             *userdata = item->userdata;
    wloopDeferredUnlink(item->loop, item);
    // The owner may free or requeue the record during the callback.
    run(userdata);
}

static int wloopProcessDeferred(wloop_t *loop, bool had_wake_reader)
{
    int ncbs = 0;
    for (;;)
    {
        // Check before taking another record, including after the last callback in a batch.
        if (UNLIKELY(had_wake_reader && ! loop->wake_reader_registered))
            return kWLoopRunErrorBackend;
        if (ncbs == DEFERRED_DRAIN_BATCH_SIZE || list_empty(&loop->deferred_ready))
            return ncbs;

        wloop_deferred_t *item = list_first_entry(&loop->deferred_ready, wloop_deferred_t, node);
        // A refused callback leaves its record linked for cancellation or cleanup.
        if (UNLIKELY(! wloopInvokeNormalCallback(loop, wloopDeferredCallbackRoot, item)))
            return ncbs;
        ++ncbs;
    }
}

#ifdef WATERWALL_WLOOP_TEST_HOOKS
static int      s_wloop_test_next_wake_write_error;
static int      s_wloop_test_next_wake_config_error;
static bool     s_wloop_test_reject_next_wake_registration;
static uint64_t s_wloop_test_wake_write_attempts;
#endif

typedef struct wio_release_no_close_msg_s
{
    wio_t   *io;
    uint32_t id;
    bool     detached;
} wio_release_no_close_msg_t;

static void wloopRefreshCachedTime(wloop_t *loop)
{
    uint64_t elapsed_us = loop->cur_hrtime - loop->start_hrtime;

    loop->cur_time_ms = loop->start_ms + (elapsed_us / 1000);
    loop->cur_time    = loop->cur_time_ms / 1000;
    loop->cur_time_us = (loop->start_ms * 1000) + elapsed_us;
}

static int timersCompare(const struct heap_node *lhs, const struct heap_node *rhs)
{
    return TIMER_ENTRY(lhs)->next_timeout < TIMER_ENTRY(rhs)->next_timeout;
}

static void wtimerFreeAllocation(wtimer_t *timer)
{
    assert(timer != NULL);
    if (timer->allocation_pool != NULL)
    {
        genericpoolReuseItem(timer->allocation_pool, timer);
        return;
    }
    eventloopFree(timer);
}

static int wloopProcessIdles(wloop_t *loop)
{
    int               nidles = 0;
    struct list_node *node   = loop->idles.next;
    widle_t          *idle   = NULL;
    while (node != &loop->idles)
    {
        idle = IDLE_ENTRY(node);
        node = node->next;
        if (idle->repeat != INFINITE)
        {
            --idle->repeat;
        }
        if (idle->repeat == 0)
        {
            // NOTE: Just mark it as destroy and remove from list.
            // Real deletion occurs after wloopProcessPendings.
            __widle_del(idle);
        }
        EVENT_PENDING(idle);
        ++nidles;
    }
    return nidles;
}

static int __wloop_process_timers(struct heap *timers, uint64_t timeout)
{
    int       ntimers = 0;
    wtimer_t *timer   = NULL;
    while (timers->root)
    {
        // NOTE: root of minheap has min timeout.
        timer = TIMER_ENTRY(timers->root);
        if (timer->next_timeout > timeout)
        {
            break;
        }
        if (timer->repeat != INFINITE)
        {
            --timer->repeat;
        }
        if (timer->repeat == 0)
        {
            // NOTE: Just mark it as destroy and remove from heap.
            // Real deletion occurs after wloopProcessPendings.
            __wtimer_del(timer);
        }
        else
        {
            // NOTE: calc next timeout, then re-insert heap.
            heap_dequeue(timers);
            if (timer->event_type == WEVENT_TYPE_TIMEOUT)
            {
                while (timer->next_timeout <= timeout)
                {
                    timer->next_timeout += (uint64_t) ((wtimeout_t *) timer)->timeout * 1000;
                }
            }
            else if (timer->event_type == WEVENT_TYPE_PERIOD)
            {
                wperiod_t *period = (wperiod_t *) timer;
                timer->next_timeout =
                    (uint64_t) cronNextTimeout(period->minute, period->hour, period->day, period->week, period->month) *
                    1000000;
            }
            heap_insert(timers, &timer->node);
        }
        EVENT_PENDING(timer);
        ++ntimers;
    }
    return ntimers;
}

static int wloopProcessTimers(wloop_t *loop)
{
    uint64_t now     = wloopNowUS(loop);
    int      ntimers = __wloop_process_timers(&loop->timers, loop->cur_hrtime);
    ntimers += __wloop_process_timers(&loop->realtimers, now);
    return ntimers;
}

static int wloopProcessIOS(wloop_t *loop, int timeout)
{
    // That is to call IO multiplexing function such as select, poll, epoll, etc.
    int nevents = iowatcherPollEvents(loop, timeout);
    if (nevents < 0)
    {
        wlogd("poll_events error=%d", -nevents);
    }
    return nevents;
}

static bool wloopHasPollWork(const wloop_t *loop)
{
#ifdef EVENT_IOCP
    // Closed handles are inactive, but their canceled overlapped operations
    // remain kernel-owned until IOCP dequeues the completion packets.
    return loop->nios > 0 || loop->iocp_live_operations > 0;
#else
    return loop->nios > 0;
#endif
}

static void wloopReleasePending(wevent_t *event, bool callback_suppressed)
{
    event->pending = 0;
    if ((event->event_type & WEVENT_TYPE_TIMER) != 0)
    {
        ((wtimer_t *) event)->pending_reset = 0;
    }

    if (callback_suppressed && event->destroy && (event->event_type & WEVENT_TYPE_TIMER) != 0)
    {
        wtimer_t *timer = (wtimer_t *) event;

        /* A one-shot timer is removed from its heap before becoming pending.
         * Retain its allocation when quiesce suppresses the callback so an
         * owning component can still delete the timer during drain. */
        EVENT_INACTIVE(timer);
        timer->cb       = NULL;
        timer->userdata = NULL;
        timer->quiesced = 1;
        list_add_tail(&timer->quiesced_node, &timer->loop->quiesced_timers);
        return;
    }
#ifdef EVENT_IOCP
    if (event->event_type == WEVENT_TYPE_IO)
    {
        wio_t *io                 = (wio_t *) event;
        io->iocp_pending_dispatch = 0;
        if (callback_suppressed)
        {
            wioIocpRetireCompletedWithoutCallbacks(io);
            return;
        }
    }
#endif
    if (event->destroy)
    {
        if ((event->event_type & WEVENT_TYPE_TIMER) != 0)
        {
            EVENT_INACTIVE(event);
            wtimerFreeAllocation((wtimer_t *) event);
            return;
        }
#ifdef EVENT_IOCP
        if (event->event_type == WEVENT_TYPE_IO && ((wio_t *) event)->iocp_deferred_finalize)
        {
            wioIocpFinalizeDeferred((wio_t *) event);
            return;
        }
#else
        if (event->event_type == WEVENT_TYPE_IO)
        {
            wioFinalizeNow((wio_t *) event);
            return;
        }
#endif
        EVENT_DEL(event);
    }
}

static int wloopProcessPendings(wloop_t *loop)
{
    if (loop->npendings == 0)
        return 0;

    wevent_t *cur  = NULL;
    wevent_t *next = NULL;
    int       ncbs = 0;
    // NOTE: invoke event callback from high to low sorted by priority.
    for (int i = WEVENT_PRIORITY_SIZE - 1; i >= 0; --i)
    {
        cur = loop->pendings[i];
        while (cur)
        {
            next = cur->pending_next;
            if (cur->pending && cur->loop == loop)
            {
                /* Reset cancels the old expiration, not dispatch's lifetime reference. */
                bool reset_timer = (cur->event_type & WEVENT_TYPE_TIMER) != 0 && ((wtimer_t *) cur)->pending_reset;
                if (cur->active && cur->cb && ! reset_timer)
                {
                    if (LIKELY(wloopRunNormalEventCallback(loop, cur)))
                    {
                        ++ncbs;
                    }
                }
                wloopReleasePending(cur, false);
            }
            cur = next;
        }
        loop->pendings[i] = NULL;
    }
    loop->npendings = 0;
    return ncbs;
}

static void wloopCancelPendings(wloop_t *loop)
{
    for (int i = WEVENT_PRIORITY_SIZE - 1; i >= 0; --i)
    {
        wevent_t *event = loop->pendings[i];
        while (event != NULL)
        {
            wevent_t *next = event->pending_next;
            if (event->pending && event->loop == loop)
                wloopReleasePending(event, true);
            event = next;
        }
        loop->pendings[i] = NULL;
    }
    loop->npendings = 0;
}

// wloopProcessIOS -> wloopProcessTimers -> wloopProcessIdles -> wloopProcessPendings
static int wloopProcessEventsIteration(wloop_t *loop, int timeout_ms, bool idle_exit)
{
    // These are the only two stop-request observations during normal dispatch.
    // Once the post-poll checkpoint passes, the entire finite turn is admitted.
    if (UNLIKELY(! wloopNormalDispatchAllowed(loop)))
    {
        wloopCloseNormalWork(loop);
        wloopCancelPendings(loop);
        return 0;
    }
    // A continuous run may quit idle only after this pre-poll checkpoint.
    if (idle_exit)
        return 0;

    const bool paused          = wloopLoadStatus(loop) == WLOOP_STATUS_PAUSE;
    const bool had_wake_reader = loop->wake_reader_registered;
    // Capture only work present before polling. Cancellations can unlink either
    // list; new work cannot extend the current snapshot.
    if (list_empty(&loop->deferred_ready))
        list_splice_init(&loop->deferred, &loop->deferred_ready);
    if (! list_empty(&loop->deferred_ready))
        timeout_ms = 0;
    // ios -> timers -> idles
    int nios, ntimers, nidles;
    nios = ntimers = nidles = 0;

    // calc blocktime
    int32_t blocktime_ms = timeout_ms;
    if (loop->ntimers)
    {
        wloopUpdateTime(loop);
        int64_t blocktime_us = blocktime_ms * 1000;
        if (loop->timers.root)
        {
            uint64_t min_timeout = TIMER_ENTRY(loop->timers.root)->next_timeout - loop->cur_hrtime;
            blocktime_us         = min(blocktime_us, (int64_t) min_timeout);
        }
        if (loop->realtimers.root)
        {
            uint64_t min_timeout = TIMER_ENTRY(loop->realtimers.root)->next_timeout - wloopNowUS(loop);
            blocktime_us         = min(blocktime_us, (int64_t) min_timeout);
        }
        // Due timers must still give I/O and worker wakes a nonblocking poll.
        // Keep zero separate from the positive-duration rounding below.
        blocktime_ms = blocktime_us <= 0 ? 0 : (int32_t) ((blocktime_us / 1000) + 1);
        blocktime_ms = min(blocktime_ms, timeout_ms);
    }

    if (paused)
    {
        wwSleepMS(WLOOP_PAUSE_TIME);
    }
    else if (wloopHasPollWork(loop))
    {
        nios = wloopProcessIOS(loop, blocktime_ms);
        if (UNLIKELY(nios < 0))
        {
            return kWLoopRunErrorBackend;
        }
    }
    else if (blocktime_ms > 0)
    {
        wwSleepMS((unsigned int) blocktime_ms);
    }
    wloopUpdateTime(loop);
    if (UNLIKELY(! wloopNormalDispatchAllowed(loop)))
    {
        wloopCloseNormalWork(loop);
        wloopCancelPendings(loop);
        return 0;
    }
    if (paused || wloopLoadStatus(loop) == WLOOP_STATUS_STOP)
        return 0;

    if (loop->ntimers)
    {
        ntimers = wloopProcessTimers(loop);
    }

    uint32_t npendings = loop->npendings;
    if (npendings == 0)
    {
        if (loop->nidles)
        {
            nidles = wloopProcessIdles(loop);
        }
    }
    const int pending_cbs  = wloopProcessPendings(loop);
    const int deferred_cbs = wloopProcessDeferred(loop, had_wake_reader);
    if (UNLIKELY(deferred_cbs < 0))
        return deferred_cbs;
    const int ncbs = pending_cbs + deferred_cbs;
    printd("blocktime=%d nios=%d/%u ntimers=%d/%u nidles=%d/%u nactives=%d npendings=%d ncbs=%d\n",
           blocktime_ms,
           nios,
           loop->nios,
           ntimers,
           loop->ntimers,
           nidles,
           loop->nidles,
           loop->nactives,
           npendings,
           ncbs);
    discard nios;
    return ncbs;
}

static int wloopProcessEventsOnOwner(wloop_t *loop, int timeout_ms, bool idle_exit)
{
    assert(! processing_events && callback_root_depth == 0);
    processing_events = true;
    int result        = wloopProcessEventsIteration(loop, timeout_ms, idle_exit);
    processing_events = false;
    return result;
}

static void wloopStatTimerCallBack(wtimer_t *timer)
{
    wloop_t *loop = timer->loop;
    // wlog_set_level(LOG_LEVEL_DEBUG);
    wlogd("[Eventloop] worker=%ld pid=%ld uptime=%lluus cnt=%llu nactives=%u nios=%u ntimers=%u nidles=%u",
          loop->wid,
          loop->pid,
          (unsigned long long) loop->cur_hrtime - loop->start_hrtime,
          (unsigned long long) loop->loop_cnt,
          loop->nactives,
          loop->nios,
          loop->ntimers,
          loop->nidles);
}

static void eventFDReadCB(wio_t *io, sbuf_t *buf)
{
    wloop_t *loop        = io->loop;
    size_t   read_length = sbufGetLength(buf);
#if defined(OS_UNIX) && HAVE_EVENTFD
    uint64_t count;
    if (UNLIKELY(read_length != sizeof(count)))
    {
        assert(read_length == sizeof(count));
        wloge("eventfd wake read returned an invalid length: %zu", read_length);
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return;
    }
    sbufReadUnAlignedUI64(buf, &count);
    // The eventfd counter is diagnostic only. Wake data reports readiness; it
    // does not encode the number of queued custom events.
    discard count;
#else
    if (UNLIKELY(read_length == 0))
    {
        assert(read_length > 0);
        wloge("wake read returned no data");
        bufferpoolReuseBuffer(io->loop->bufpool, buf);
        return;
    }
#endif

    wloopDispatchWakeup(loop);
    bufferpoolReuseBuffer(loop->bufpool, buf);
}

void wloopDispatchWakeup(wloop_t *loop)
{
    mutexLock(&loop->custom_events_mutex);
    // Clearing this before taking the bounded snapshot lets a concurrent or
    // recursive post arm the next wake without extending the current batch.
    loop->wakeup_pending             = false;
    const size_t control_batch_count = loop->control_events.size;
    const size_t normal_batch_count  = loop->custom_events.size;
    mutexUnlock(&loop->custom_events_mutex);

    size_t control_remaining = control_batch_count;
    while (control_remaining != 0)
    {
        wevent_t     batch[CUSTOM_EVENT_DRAIN_BATCH_SIZE];
        size_t       batch_count = 0;
        const size_t wanted      = min(control_remaining, ARRAY_SIZE(batch));

        mutexLock(&loop->custom_events_mutex);
        while (batch_count < wanted && ! event_queue_empty(&loop->control_events))
        {
            batch[batch_count++] = *event_queue_front(&loop->control_events);
            event_queue_pop_front(&loop->control_events);
        }
        mutexUnlock(&loop->custom_events_mutex);

        if (UNLIKELY(batch_count == 0))
        {
            wloge("control event queue became empty inside a captured wake batch");
            break;
        }
        control_remaining -= batch_count;
        for (size_t i = 0; i < batch_count; ++i)
        {
            if (batch[i].cb)
            {
                wloopRunControlEventCallback(loop, &batch[i]);
            }
        }
    }

    size_t normal_remaining = normal_batch_count;
    while (normal_remaining != 0)
    {
        wevent_t     batch[CUSTOM_EVENT_DRAIN_BATCH_SIZE];
        size_t       batch_count = 0;
        const size_t wanted      = min(normal_remaining, ARRAY_SIZE(batch));

        mutexLock(&loop->custom_events_mutex);
        while (batch_count < wanted && ! event_queue_empty(&loop->custom_events))
        {
            batch[batch_count++] = *event_queue_front(&loop->custom_events);
            event_queue_pop_front(&loop->custom_events);
        }
        mutexUnlock(&loop->custom_events_mutex);

        if (batch_count == 0)
        {
            break;
        }
        normal_remaining -= batch_count;
        for (size_t i = 0; i < batch_count; ++i)
        {
            // Do not hold custom_events_mutex across callbacks: a callback may
            // post more work, which belongs to the separately armed next wake.
            // The captured batch belongs to this admitted turn.
            if (batch[i].cb)
            {
                discard wloopRunNormalEventCallback(loop, &batch[i]);
            }
        }
    }
}

bool wloopIOIsControl(const wio_t *io)
{
    return io != NULL && io->loop != NULL && io->io_slot == io->loop->eventfds[EVENTFDS_READ_INDEX] &&
           io->read_cb == eventFDReadCB;
}

#ifdef OS_UNIX
static bool wloopConfigureWakeFD(int fd)
{
    int flags;
    int descriptor_flags;

#ifdef WATERWALL_WLOOP_TEST_HOOKS
    if (s_wloop_test_next_wake_config_error != 0)
    {
        errno                               = s_wloop_test_next_wake_config_error;
        s_wloop_test_next_wake_config_error = 0;
        return false;
    }
#endif

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
    {
        return false;
    }

    descriptor_flags = fcntl(fd, F_GETFD, 0);
    if (descriptor_flags < 0 || fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0)
    {
        return false;
    }

    return true;
}
#else
static bool wloopConfigureWakeFD(int fd)
{
#ifdef WATERWALL_WLOOP_TEST_HOOKS
    if (s_wloop_test_next_wake_config_error != 0)
    {
        WSASetLastError(s_wloop_test_next_wake_config_error);
        s_wloop_test_next_wake_config_error = 0;
        return false;
    }
#endif
    return nonBlocking(fd) == 0;
}
#endif

static void wloopCloseUnregisteredEventFDS(wloop_t *loop)
{
#if defined(OS_UNIX) && HAVE_EVENTFD
    // eventfd uses one descriptor for both indexes.
    SAFE_CLOSE(loop->eventfds[EVENTFDS_READ_INDEX]);
    loop->eventfds[EVENTFDS_WRITE_INDEX] = -1;
#elif defined(OS_UNIX) && HAVE_PIPE
    SAFE_CLOSE(loop->eventfds[EVENTFDS_READ_INDEX]);
    SAFE_CLOSE(loop->eventfds[EVENTFDS_WRITE_INDEX]);
#else
    SAFE_CLOSESOCKET(loop->eventfds[EVENTFDS_READ_INDEX]);
    SAFE_CLOSESOCKET(loop->eventfds[EVENTFDS_WRITE_INDEX]);
#endif
    loop->wakeup_pending = false;
}

static int wloopCreateEventFDS(wloop_t *loop)
{
    assert(loop->eventfds[EVENTFDS_READ_INDEX] == -1);
    assert(loop->eventfds[EVENTFDS_WRITE_INDEX] == -1);

#if defined(OS_UNIX) && HAVE_EVENTFD
    int eventfd_flags = 0;
#ifdef EFD_NONBLOCK
    eventfd_flags |= EFD_NONBLOCK;
#endif
#ifdef EFD_CLOEXEC
    eventfd_flags |= EFD_CLOEXEC;
#endif
    int efd = eventfd(0, eventfd_flags);
    if (efd < 0)
    {
        wloge("eventfd create failed: %s:%d", socketStrError(errno), errno);
        return -1;
    }
    loop->eventfds[0] = loop->eventfds[1] = efd;
    if (! wloopConfigureWakeFD(efd))
    {
        int error = errno;
        wloge("eventfd configuration failed: %s:%d", socketStrError(error), error);
        wloopCloseUnregisteredEventFDS(loop);
        return -1;
    }
#elif defined(OS_UNIX) && HAVE_PIPE
    if (pipe(loop->eventfds) != 0)
    {
        wloge("pipe create failed: %s:%d", socketStrError(errno), errno);
        return -1;
    }
    if (! wloopConfigureWakeFD(loop->eventfds[EVENTFDS_READ_INDEX]) ||
        ! wloopConfigureWakeFD(loop->eventfds[EVENTFDS_WRITE_INDEX]))
    {
        int error = errno;
        wloge("pipe configuration failed: %s:%d", socketStrError(error), error);
        wloopCloseUnregisteredEventFDS(loop);
        return -1;
    }
#else
    if (createSocketPair(AF_INET, SOCK_STREAM, 0, loop->eventfds) != 0)
    {
        int error = socketERRNO();
        wloge("socketpair create failed: %s:%d", socketStrError(error), error);
        return -1;
    }
    if (! wloopConfigureWakeFD(loop->eventfds[EVENTFDS_READ_INDEX]) ||
        ! wloopConfigureWakeFD(loop->eventfds[EVENTFDS_WRITE_INDEX]))
    {
        int error = socketERRNO();
        wloge("socketpair configuration failed: %s:%d", socketStrError(error), error);
        wloopCloseUnregisteredEventFDS(loop);
        return -1;
    }
#endif

    const int read_fd = loop->eventfds[EVENTFDS_READ_INDEX];
    if (UNLIKELY(read_fd < 0 || read_fd > WIO_MAX_FD))
    {
        wloge("wake read descriptor %d cannot be registered", read_fd);
        wloopCloseUnregisteredEventFDS(loop);
        return -1;
    }

    return 0;
}

static bool wloopHasWakePools(const wloop_t *loop)
{
    return loop->bufpool != NULL && GSTATE.flag_initialized && GSTATE.shortcut_wios_pools != NULL && loop->wid >= 0 &&
           loop->wid < getWorkersCount() && GSTATE.shortcut_wios_pools[loop->wid] != NULL;
}

static bool wloopEnsureWakeDescriptorsLocked(wloop_t *loop)
{
    return loop->eventfds[EVENTFDS_WRITE_INDEX] != -1 ||
           (loop->control_admission_open && wloopHasWakePools(loop) && wloopCreateEventFDS(loop) == 0);
}

// The queue lock serializes pre-dispatch wake construction and the dispatch
// handoff. Runtime loops prepare before handing off to any producer.
static bool wloopPrepareWakeupLocked(wloop_t *loop)
{
    if (loop->wake_reader_registered)
    {
        return true;
    }
    if (! loop->control_admission_open || ! wloopEnsureWakeDescriptorsLocked(loop))
    {
        return false;
    }

    const int read_fd = loop->eventfds[EVENTFDS_READ_INDEX];
#ifdef WATERWALL_WLOOP_TEST_HOOKS
    if (s_wloop_test_reject_next_wake_registration)
    {
        s_wloop_test_reject_next_wake_registration = false;
        wloge("wake read descriptor %d cannot be registered", read_fd);
        wloopCloseUnregisteredEventFDS(loop);
        return false;
    }
#endif

    wio_t *io = wioGet(loop, read_fd);
    if (UNLIKELY(io == NULL))
    {
        wloopCloseUnregisteredEventFDS(loop);
        return false;
    }

    io->read_cb = eventFDReadCB;
    if (UNLIKELY(wioRead(io) != 0))
    {
        // The backend closed the read side. Its WIO remains in the loop's inventory.
        loop->eventfds[EVENTFDS_READ_INDEX] = -1;
        wloopCloseUnregisteredEventFDS(loop);
        return false;
    }
    io->close_cb                 = eventFDCloseCB;
    io->priority = WEVENT_HIGH_PRIORITY;
    loop->wake_reader_registered = true;
    ++loop->intern_nevents;
    return true;
}

bool wloopPrepareWakeup(wloop_t *loop)
{
    assert(loop != NULL);

    mutexLock(&loop->custom_events_mutex);
    const bool ready = ! loop->dispatch_started && wloopPrepareWakeupLocked(loop);
    mutexUnlock(&loop->custom_events_mutex);
    return ready;
}

static void eventFDCloseCB(wio_t *io)
{
    wloop_t *loop = io->loop;
    mutexLock(&loop->custom_events_mutex);
    assert(wloopIOIsControl(io));
    // The closing WIO owns the read descriptor.
    loop->eventfds[EVENTFDS_READ_INDEX] = -1;
    loop->wake_reader_registered        = false;
    wloopCloseUnregisteredEventFDS(loop);
    --loop->intern_nevents;
    mutexUnlock(&loop->custom_events_mutex);
}

/**
 * @brief Ensure that one readiness notification is armed for the loop.
 *
 * Must be called with custom_events_mutex held. A successful write and a
 * would-block result both arm the wake: would-block proves that the nonblocking
 * transport already contains unread wake data.
 */
static bool wloopArmWakeupLocked(wloop_t *loop)
{
    int nwrite = 0;
    int error  = 0;

    if (loop->wakeup_pending)
    {
        return true;
    }

    if (loop->eventfds[EVENTFDS_WRITE_INDEX] == -1)
    {
        if (loop->dispatch_started)
        {
            return false;
        }
#ifdef EVENT_IOCP
        // A short-lived producer can publish a byte, but Windows cancels a
        // native receive when its issuing thread exits. Leave it to the owner.
        if (! wloopEnsureWakeDescriptorsLocked(loop))
#else
        if (! wloopPrepareWakeupLocked(loop))
#endif
        {
            return false;
        }
    }

retry:;
#ifdef WATERWALL_WLOOP_TEST_HOOKS
    ++s_wloop_test_wake_write_attempts;
    if (s_wloop_test_next_wake_write_error != 0)
    {
        error                              = s_wloop_test_next_wake_write_error;
        s_wloop_test_next_wake_write_error = 0;
#ifdef OS_WIN
        WSASetLastError(error);
#else
        errno = error;
#endif
        nwrite = -1;
        goto classify;
    }
#endif

#if defined(OS_UNIX) && HAVE_EVENTFD
    uint64_t count = 1;
    nwrite         = (int) write(loop->eventfds[EVENTFDS_WRITE_INDEX], &count, sizeof(count));
#elif defined(OS_UNIX) && HAVE_PIPE
    nwrite = (int) write(loop->eventfds[EVENTFDS_WRITE_INDEX], "e", 1);
#else
    nwrite = send(loop->eventfds[EVENTFDS_WRITE_INDEX], "e", 1, 0);
#endif

#ifdef WATERWALL_WLOOP_TEST_HOOKS
classify:
#endif
    if (nwrite < 0)
    {
#if defined(OS_UNIX) && (HAVE_EVENTFD || HAVE_PIPE)
        error = errno;
#else
        error = socketERRNO();
#endif
        if (error == EINTR)
        {
            goto retry;
        }
        if (error == EAGAIN
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
            || error == EWOULDBLOCK
#endif
        )
        {
            loop->wakeup_pending = true;
            return true;
        }
        wloge("wakeup write failed: %s:%d", socketStrError(error), error);
        return false;
    }

#if defined(OS_UNIX) && HAVE_EVENTFD
    const int expected = (int) sizeof(uint64_t);
#else
    const int expected = 1;
#endif
    if (nwrite != expected)
    {
        wloge("wakeup write was incomplete: wrote %d of %d bytes", nwrite, expected);
        return false;
    }

    loop->wakeup_pending = true;
    return true;
}

static bool wloopPrepareDispatchLocked(wloop_t *loop)
{
    // Rearm accepted work if a previous owner-side initialization attempt
    // lost its wake byte when cleaning up a failed reader registration.
    return wloopPrepareWakeupLocked(loop) &&
           ((event_queue_empty(&loop->custom_events) && event_queue_empty(&loop->control_events)) ||
            wloopArmWakeupLocked(loop));
}

int wloopProcessEvents(wloop_t *loop, int timeout_ms)
{
    if (processing_events || callback_root_depth != 0)
        return kWLoopRunErrorAlreadyRunning;
    atomicStoreExplicit(&loop->deferred_owner_tid, getTID(), memory_order_relaxed);
    // A standalone timer loop can dispatch without a wake channel. If a
    // producer already prepared descriptors, the owner must register the reader.
    mutexLock(&loop->custom_events_mutex);
    loop->dispatch_started = true;
    const bool needs_wake  = loop->eventfds[EVENTFDS_READ_INDEX] != -1 || wloopHasWakePools(loop);
    const bool ready       = ! loop->normal_admission_open || ! needs_wake || wloopPrepareDispatchLocked(loop);
    // Let a fresh standalone loop collect work and accept wloopStop() during the step.
    const bool start_step =
        ready && ! loop->worker_owned && wloopLoadStatus(loop) == WLOOP_STATUS_STOP && loop->normal_admission_open;
    if (start_step)
        wloopStoreStatus(loop, WLOOP_STATUS_RUNNING);
    mutexUnlock(&loop->custom_events_mutex);

    if (UNLIKELY(! ready))
        return kWLoopRunErrorWakeupInit;
    const int result = wloopProcessEventsOnOwner(loop, timeout_ms, false);
    if (start_step)
        wloopStoreStatus(loop, WLOOP_STATUS_STOP);
    return result;
}

bool wloopPostEvent(wloop_t *loop, wevent_t *ev)
{
    if (loop == NULL || ev == NULL)
    {
        return false;
    }

    wevent_t queued = *ev;
    queued.loop     = loop;
    if (queued.event_type == 0)
    {
        queued.event_type = WEVENT_TYPE_CUSTOM;
    }
    if (queued.event_id == 0)
    {
        queued.event_id = wloopGetNextEventID();
    }

    bool success = false;
    mutexLock(&loop->custom_events_mutex);
    if (! loop->normal_admission_open)
    {
        goto unlock;
    }
    if (! wloopArmWakeupLocked(loop))
    {
        wloge("wloopPostEvent failed!");
        goto unlock;
    }
    if (loop->custom_events.maxsize == 0)
    {
        event_queue_init(&loop->custom_events, CUSTOM_EVENT_QUEUE_INIT_SIZE);
    }
    // Ownership contract: the queue stores a copy of *ev, so the caller may pass
    // a stack object and does not need to keep it alive after this returns.
    event_queue_push_back(&loop->custom_events, &queued);
    success = true;
unlock:
    mutexUnlock(&loop->custom_events_mutex);
    return success;
}

bool wloopPostControlEvent(wloop_t *loop, wevent_t *ev)
{
    if (loop == NULL || ev == NULL)
    {
        return false;
    }

    wevent_t queued = *ev;
    queued.loop     = loop;
    if (queued.event_type == 0)
    {
        queued.event_type = WEVENT_TYPE_CUSTOM;
    }
    if (queued.event_id == 0)
    {
        queued.event_id = wloopGetNextEventID();
    }

    bool success = false;
    mutexLock(&loop->custom_events_mutex);
    if (! loop->control_admission_open)
    {
        goto unlock;
    }
    if (! wloopArmWakeupLocked(loop))
    {
        goto unlock;
    }
    if (loop->control_events.maxsize == 0)
    {
        event_queue_init(&loop->control_events, CUSTOM_EVENT_QUEUE_INIT_SIZE);
    }
    event_queue_push_back(&loop->control_events, &queued);
    success = true;
unlock:
    mutexUnlock(&loop->custom_events_mutex);
    return success;
}

static void wloopInit(wloop_t *loop)
{
#ifdef OS_WIN
    WSAInit();
#endif
#ifdef SIGPIPE
    // NOTE: if not ignore SIGPIPE, write twice when peer close will lead to exit process by SIGPIPE.
    signal(SIGPIPE, SIG_IGN);
#endif

    atomic_init(&loop->status, WLOOP_STATUS_STOP);
    loop->pid = getTID();
    atomic_init(&loop->stop_requested, false);
    loop->normal_admission_open  = true;
    loop->control_admission_open = true;
    // loop->tid = getTID();  tid is taken at wloop_create

    // idles
    list_init(&loop->idles);
    list_init(&loop->deferred);
    list_init(&loop->deferred_ready);
    atomic_init(&loop->deferred_owner_tid, getTID());

    // timers
    heap_init(&loop->timers, timersCompare);
    heap_init(&loop->realtimers, timersCompare);
    list_init(&loop->quiesced_timers);

    // ios
    // NOTE: io_array_init when wioGet -> io_array_resize
    // io_array_init(&loop->ios, IO_ARRAY_INIT_SIZE);

    // NOTE: iowatcherInit when wioAdd -> iowatcherAddEvent
    // iowatcherInit(loop);

    // custom_events
    mutexInit(&loop->custom_events_mutex);
    loop->eventfds[0] = loop->eventfds[1] = -1;
    loop->wakeup_pending                  = false;

    // NOTE: init start_time here, because wtimerAdd use it.
    loop->start_ms     = getTimeOfDayMS();
    loop->start_hrtime = loop->cur_hrtime = getHRTimeUs();
    wloopRefreshCachedTime(loop);
}

#ifdef EVENT_IOCP
// Diagnostic bounds for the native IOCP shutdown drain.
#define WLOOP_IOCP_SHUTDOWN_POLL_MS    20
#define WLOOP_IOCP_SHUTDOWN_TIMEOUT_MS 5000

static bool wloopDrainNativeIocp(wloop_t *loop)
{
    if (loop->iowatcher == NULL)
    {
        return loop->iocp_live_operations == 0;
    }
    // Every wio_t has been closed (cancellation requested) but their OVERLAPPED
    // structures and buffers are still referenced by the kernel. Drain the
    // (canceled) completions before tearing down the descriptor table and IOCP
    // handle. iowatcherPollEvents' inactive path retires them without user
    // callbacks and finalizes deferred wio_t objects as their last record retires.
    uint64_t deadline = getHRTimeUs() + (uint64_t) WLOOP_IOCP_SHUTDOWN_TIMEOUT_MS * 1000;
    while (loop->iocp_live_operations > 0)
    {
        iowatcherPollEvents(loop, WLOOP_IOCP_SHUTDOWN_POLL_MS);
        if (getHRTimeUs() >= deadline)
        {
            // Prefer a leak-safe shutdown over a use-after-free: the kernel may
            // still touch these records, so do not free them here.
            wloge("wloop shutdown: %u native IOCP operations still live (posted=%u) after %d ms; "
                  "refusing unsafe teardown",
                  loop->iocp_live_operations,
                  loop->iocp_posted_operations,
                  WLOOP_IOCP_SHUTDOWN_TIMEOUT_MS);
            return false;
        }
    }
    return true;
}
#endif

static bool wloopCleanup(wloop_t *loop)
{
    wloopDiscardDeferred(loop);
    // pendings
    printd("cleanup pendings...\n");
    for (int i = 0; i < WEVENT_PRIORITY_SIZE; ++i)
    {
        /*
         * Pending membership is a lifetime reference. Shutdown suppresses these
         * callbacks, but a due one-shot timer has already left its heap and must
         * be moved onto the quiesced reclamation list before the pending array is
         * discarded. Destroyed NIOs detached from ios are reclaimed here; live
         * non-timer cleanup remains owned by the collections below.
         */
        wevent_t *cur = loop->pendings[i];
        while (cur != NULL)
        {
            wevent_t *next = cur->pending_next;
            if (cur->pending && cur->loop == loop)
            {
                if ((cur->event_type & WEVENT_TYPE_TIMER) != 0)
                {
                    wloopReleasePending(cur, true);
                }
#ifndef EVENT_IOCP
                else if (cur->event_type == WEVENT_TYPE_IO)
                {
                    wloopReleasePending(cur, true);
                }
#endif
#ifdef EVENT_IOCP
                else
                {
                    cur->pending = 0;
                }
                if (cur->event_type == WEVENT_TYPE_IO)
                {
                    wio_t *io                 = (wio_t *) cur;
                    io->iocp_pending_dispatch = 0;
                    wioIocpRetireCompletedWithoutCallbacks(io);
                }
#endif
            }
            cur = next;
        }
        loop->pendings[i] = NULL;
    }
    loop->npendings = 0;

    // ios
    printd("cleanup ios...\n");
    for (size_t i = 0; i < loop->ios.maxsize; ++i)
    {
        wio_t *io = loop->ios.ptr[i];
        if (io)
        {
            if (io->release_no_close)
            {
                wioReleaseNoCloseNow(io);
            }
            else
            {
                wioFree(io);
            }
        }
    }
#ifdef EVENT_IOCP
    // Native IOCP: wioFree above only requested cancellation for ios with
    // outstanding records (they were detached and deferred). Drain their kernel
    // completions before freeing the descriptor table and closing the IOCP handle.
    if (! wloopDrainNativeIocp(loop))
    {
        return false;
    }
#endif
    io_array_cleanup(&loop->ios);

    // idles
    printd("cleanup idles...\n");
    struct list_node *node = loop->idles.next;
    widle_t          *idle;
    while (node != &loop->idles)
    {
        idle = IDLE_ENTRY(node);
        node = node->next;
        EVENTLOOP_FREE(idle);
    }
    list_init(&loop->idles);

    // timers
    printd("cleanup timers...\n");
    wtimer_t *timer;
    while (loop->timers.root)
    {
        timer = TIMER_ENTRY(loop->timers.root);
        heap_dequeue(&loop->timers);
        wtimerFreeAllocation(timer);
    }
    heap_init(&loop->timers, NULL);
    while (loop->realtimers.root)
    {
        timer = TIMER_ENTRY(loop->realtimers.root);
        heap_dequeue(&loop->realtimers);
        wtimerFreeAllocation(timer);
    }
    heap_init(&loop->realtimers, NULL);
    while (! list_empty(&loop->quiesced_timers))
    {
        struct list_node *timer_node = loop->quiesced_timers.next;
        list_del(timer_node);
        timer = container_of(timer_node, wtimer_t, quiesced_node);
        wtimerFreeAllocation(timer);
    }
    list_init(&loop->quiesced_timers);

    // iowatcher
    iowatcherCleanUp(loop);

    // custom_events
    mutexLock(&loop->custom_events_mutex);
    wloopCloseUnregisteredEventFDS(loop);
    event_queue_cleanup(&loop->custom_events);
    event_queue_cleanup(&loop->control_events);
    mutexUnlock(&loop->custom_events_mutex);
    mutexDestroy(&loop->custom_events_mutex);
    return true;
}

void wloopQuiesceNormalWork(wloop_t *loop)
{
    if (loop == NULL)
    {
        return;
    }

    assert(currentThreadOwnsWorker((wid_t) loop->wid));
    wloopBeginQuiesce(loop);

    wloopDiscardDeferred(loop);
    wloopCancelPendings(loop);

    mutexLock(&loop->custom_events_mutex);
    loop->control_admission_open = false;
    while (! event_queue_empty(&loop->control_events))
    {
        wevent_t ev = *event_queue_front(&loop->control_events);
        event_queue_pop_front(&loop->control_events);
        mutexUnlock(&loop->custom_events_mutex);
        if (ev.cb)
        {
            wloopRunControlEventCallback(loop, &ev);
        }
        mutexLock(&loop->custom_events_mutex);
    }
    while (! event_queue_empty(&loop->custom_events))
    {
        event_queue_pop_front(&loop->custom_events);
    }
    loop->wakeup_pending = false;
    mutexUnlock(&loop->custom_events_mutex);

    while (! list_empty(&loop->idles))
    {
        widleDelete(IDLE_ENTRY(loop->idles.next));
    }
    while (loop->timers.root != NULL)
    {
        wtimerQuiesce(TIMER_ENTRY(loop->timers.root));
    }
    while (loop->realtimers.root != NULL)
    {
        wtimerQuiesce(TIMER_ENTRY(loop->realtimers.root));
    }
}

wloop_t *wloopCreate(int flags, buffer_pool_t *swimmingpool, long wid)
{
    wloop_t *loop;
    EVENTLOOP_ALLOC_SIZEOF(loop);
    wloopInit(loop);
    loop->flags |= (uint32_t) flags;
    loop->bufpool = swimmingpool;
    loop->wid     = wid;
    // wlogd("wloopCreate tid=%ld", loop->tid);
    return loop;
}

wloop_t *wloopCreateWorker(int flags, buffer_pool_t *pool, long wid)
{
    assert(wid >= 0 && wid < kInvalidWID);
    wloop_t *loop      = wloopCreate(flags, pool, wid);
    loop->worker_owned = true;
    return loop;
}

void wloopDestroy(wloop_t **pp)
{
    if (pp == NULL || *pp == NULL)
        return;
    wloop_t *loop = *pp;
    if (wloopLoadStatus(loop) == WLOOP_STATUS_DESTROY)
        return;
    wloopBeginQuiesce(loop);
    wloopStoreStatus(loop, WLOOP_STATUS_DESTROY);
    // wlogd("Eventloop shutdown worker=%ld", loop->wid);
    if (! wloopCleanup(loop))
    {
        /*
         * Kernel-owned OVERLAPPED records still reference the loop, IOCP handle,
         * descriptor array, wio pool, and buffer pool. Continuing cleanup would
         * turn a bounded shutdown delay into a use-after-free. Terminate without
         * running further teardown; the operating system reclaims the retained
         * dependency graph atomically with process exit.
         */
        wlogf("fatal native IOCP shutdown: dependency graph retained; terminating without further teardown");
        _Exit(EXIT_FAILURE);
    }
    EVENTLOOP_FREE(loop);
    *pp = NULL;
}

#ifdef DEBUG
thread_local wtimer_t *_loop_debug_timer = NULL;
#endif

wloop_run_result_e wloopRun(wloop_t *loop)
{
    if (loop == NULL)
        return kWLoopRunErrorNull;
    if (processing_events || callback_root_depth != 0)
        return kWLoopRunErrorAlreadyRunning;

    mutexLock(&loop->custom_events_mutex);
    if (wloopLoadStatus(loop) == WLOOP_STATUS_RUNNING)
    {
        mutexUnlock(&loop->custom_events_mutex);
        return kWLoopRunErrorAlreadyRunning;
    }
    atomicStoreExplicit(&loop->deferred_owner_tid, getTID(), memory_order_relaxed);
    wloopStoreStatus(loop, WLOOP_STATUS_RUNNING);
    loop->dispatch_started = true;
    const bool wake_ready  = ! loop->normal_admission_open || wloopPrepareDispatchLocked(loop);
    mutexUnlock(&loop->custom_events_mutex);

    wloop_run_result_e result = kWLoopRunNoEvents;
    loop->pid                 = getTID();
    if (! wake_ready)
    {
        result = kWLoopRunErrorWakeupInit;
        goto exit_loop;
    }

#ifdef DEBUG
    if (loop->intern_nevents == 1)
    {
        _loop_debug_timer = wtimerAdd(loop, wloopStatTimerCallBack, WLOOP_STAT_TIMEOUT, INFINITE);
        if (_loop_debug_timer != NULL)
        {
            ++loop->intern_nevents;
        }
    }
#endif

    while (wloopLoadStatus(loop) != WLOOP_STATUS_STOP)
    {
        ++loop->loop_cnt;
        bool idle_exit = false;
        if ((loop->flags & WLOOP_FLAG_QUIT_WHEN_NO_ACTIVE_EVENTS) && loop->nactives <= loop->intern_nevents)
        {
            // Posted cleanup and custom work do not contribute to nactives.
            mutexLock(&loop->custom_events_mutex);
            idle_exit = event_queue_empty(&loop->control_events) && event_queue_empty(&loop->custom_events);
            mutexUnlock(&loop->custom_events_mutex);
        }
        const int process_result = wloopProcessEventsOnOwner(loop, WLOOP_MAX_BLOCK_TIME, idle_exit);
        if (UNLIKELY(process_result < 0))
        {
            result = (wloop_run_result_e) process_result;
            break;
        }
        if (! loop->normal_admission_open)
        {
            result = kWLoopRunQuiesced;
            break;
        }
        if (idle_exit || (loop->flags & WLOOP_FLAG_RUN_ONCE))
        {
            break;
        }
    }

exit_loop:
    wloopStoreStatus(loop, WLOOP_STATUS_STOP);
    loop->end_hrtime = getHRTimeUs();

    if (loop->flags & WLOOP_FLAG_AUTO_FREE)
    {
        wloopDestroy(&loop);
    }
    return result;
}

int wloopWakeup(wloop_t *loop)
{
    wevent_t ev;
    memoryZero(&ev, sizeof(ev));
    return wloopPostEvent(loop, &ev) ? 0 : -1;
}

bool wloopCloseNormalAdmission(wloop_t *loop)
{
    if (loop == NULL)
    {
        return false;
    }

    mutexLock(&loop->custom_events_mutex);
    if (atomicLoadExplicit(&loop->stop_requested, memory_order_relaxed))
    {
        mutexUnlock(&loop->custom_events_mutex);
        return true;
    }

    atomicStoreExplicit(&loop->stop_requested, true, memory_order_relaxed);
    const bool woken = wloopArmWakeupLocked(loop);
    mutexUnlock(&loop->custom_events_mutex);

    return woken;
}

bool wloopRequestQuiesce(wloop_t *loop)
{
    return wloopCloseNormalAdmission(loop);
}

#ifdef WATERWALL_WLOOP_TEST_HOOKS
void wloopTestSetNextWakeWriteError(int error)
{
    s_wloop_test_next_wake_write_error = error;
}

void wloopTestSetNextWakeConfigError(int error)
{
    s_wloop_test_next_wake_config_error = error;
}

void wloopTestRejectNextWakeRegistration(void)
{
    s_wloop_test_reject_next_wake_registration = true;
}

uint64_t wloopTestWakeWriteAttempts(void)
{
    return s_wloop_test_wake_write_attempts;
}

bool wloopTestWakeupPending(wloop_t *loop)
{
    bool pending;

    mutexLock(&loop->custom_events_mutex);
    pending = loop->wakeup_pending;
    mutexUnlock(&loop->custom_events_mutex);
    return pending;
}

wloop_test_wake_backend_e wloopTestWakeBackend(void)
{
#if defined(OS_UNIX) && HAVE_EVENTFD
    return kWLoopTestWakeBackendEventFD;
#elif defined(OS_UNIX) && HAVE_PIPE
    return kWLoopTestWakeBackendPipe;
#else
    return kWLoopTestWakeBackendSocketPair;
#endif
}
#endif

bool wloopQuiesceRequested(wloop_t *loop)
{
    return loop != NULL && atomicLoadExplicit(&loop->stop_requested, memory_order_relaxed);
}

int wloopStop(wloop_t *loop)
{
    if (loop == NULL)
        return -1;
    if (wloopLoadStatus(loop) == WLOOP_STATUS_STOP)
        return -2;
    wlogd("wloopStop tid=%ld", getTID());
    discard wloopRequestQuiesce(loop);
    return 0;
}

int wloopPause(wloop_t *loop)
{
    if (wloopLoadStatus(loop) == WLOOP_STATUS_RUNNING)
    {
        wloopStoreStatus(loop, WLOOP_STATUS_PAUSE);
    }
    return 0;
}

int wloopResume(wloop_t *loop)
{
    if (wloopLoadStatus(loop) == WLOOP_STATUS_PAUSE)
    {
        wloopStoreStatus(loop, WLOOP_STATUS_RUNNING);
    }
    return 0;
}

wloop_status_e wloopStatus(wloop_t *loop)
{
    return wloopLoadStatus(loop);
}

void wloopUpdateTime(wloop_t *loop)
{
    loop->cur_hrtime    = getHRTimeUs();
    uint64_t elapsed_us = loop->cur_hrtime - loop->start_hrtime;
    uint64_t elapsed_ms = elapsed_us / 1000;
    uint64_t now_ms     = loop->start_ms + elapsed_ms;
    uint64_t system_ms  = getTimeOfDayMS();
    uint64_t drift_ms   = system_ms >= now_ms ? system_ms - now_ms : now_ms - system_ms;
    /* Compare complete timestamps: rounding the origin and elapsed time
     * separately can mistake an ordinary second boundary for a clock change. */
    if (drift_ms >= 1000)
    {
        // systemtime changed, we adjust start_ms
        loop->start_ms = system_ms - elapsed_ms;
    }
    wloopRefreshCachedTime(loop);
}

uint64_t wloopNow(wloop_t *loop)
{
    return loop->cur_time;
}

uint64_t wloopNowMS(wloop_t *loop)
{
    return loop->cur_time_ms;
}

uint64_t wloopNowUS(wloop_t *loop)
{
    return loop->cur_time_us;
}

uint64_t wloopNowLoopRunTime(wloop_t *loop)
{
    return loop->cur_hrtime;
}

uint64_t wloopNowMonotonicMS(wloop_t *loop)
{
    return loop->cur_hrtime / 1000U;
}

uint64_t wioGetLastReadTime(wio_t *io)
{
    wloop_t *loop = io->loop;
    return loop->start_ms + ((io->last_read_hrtime - loop->start_hrtime) / 1000);
}

uint64_t wioGetLastWriteTime(wio_t *io)
{
    wloop_t *loop = io->loop;
    return loop->start_ms + ((io->last_write_hrtime - loop->start_hrtime) / 1000);
}

long wloopPID(wloop_t *loop)
{
    return loop->pid;
}

long wloopGetWid(wloop_t *loop)
{
    return loop->wid;
}

uint64_t wloopCount(wloop_t *loop)
{
    return loop->loop_cnt;
}

uint32_t wloopNIOS(wloop_t *loop)
{
    return loop->nios;
}

uint32_t wloopNTimers(wloop_t *loop)
{
    return loop->ntimers;
}

uint32_t wloopNIdles(wloop_t *loop)
{
    return loop->nidles;
}

uint32_t wloopNActives(wloop_t *loop)
{
    return loop->nactives;
}

buffer_pool_t *wloopGetBufferPool(wloop_t *loop)
{
    return loop->bufpool;
}

long wloopGetWID(wloop_t *loop)
{
    return loop->wid;
}

void wloopSetUserData(wloop_t *loop, void *userdata)
{
    loop->userdata = userdata;
}

void *wloopGetUserData(wloop_t *loop)
{
    return loop->userdata;
}

widle_t *widleAdd(wloop_t *loop, widle_cb cb, uint32_t repeat)
{
    if (loop == NULL)
    {
        return NULL;
    }
    if (UNLIKELY(! loop->normal_admission_open))
    {
        return NULL;
    }
    widle_t *idle;
    EVENTLOOP_ALLOC_SIZEOF(idle);
    idle->event_type = WEVENT_TYPE_IDLE;
    idle->priority   = WEVENT_LOWEST_PRIORITY;
    idle->repeat     = repeat;
    list_add(&idle->node, &loop->idles);
    EVENT_ADD(loop, idle, cb);
    loop->nidles++;
    return idle;
}

static void __widle_del(widle_t *idle)
{
    if (idle->destroy)
        return;
    idle->destroy = 1;
    list_del(&idle->node);
    idle->loop->nidles--;
}

void widleDelete(widle_t *idle)
{
    if (! idle->active)
        return;
    __widle_del(idle);
    EVENT_DEL(idle);
}

static uint64_t wtimeoutNextDeadline(const wtimeout_t *timer, uint64_t now_us)
{
    uint64_t deadline = now_us + (uint64_t) timer->timeout * 1000;
    if (! timer->exact_deadline && timer->timeout >= 1000 && timer->timeout % 100 == 0)
    {
        deadline = deadline / 100000 * 100000;
    }
    return deadline;
}

static wtimer_t *wtimerAddTimeout(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat,
                                  bool exact_deadline)
{
    if (loop == NULL || timeout_ms == 0)
        return NULL;
    if (UNLIKELY(! loop->normal_admission_open))
    {
        return NULL;
    }
    /* Foreign startup callers cannot borrow the loop owner's local pool. */
    generic_pool_t *pool = currentThreadOwnsWorker((wid_t) loop->wid) ? loop->timer_pool : NULL;
    wtimeout_t *timer;
    if (pool != NULL)
    {
        timer = genericpoolGetItem(pool);
        memoryZero(timer, sizeof(*timer));
        timer->allocation_pool = pool;
    }
    else
    {
        EVENTLOOP_ALLOC_SIZEOF(timer);
    }
    timer->event_type     = WEVENT_TYPE_TIMEOUT;
    timer->priority       = WEVENT_HIGHEST_PRIORITY;
    timer->repeat         = repeat;
    timer->timeout        = timeout_ms;
    timer->exact_deadline = exact_deadline;
    wloopUpdateTime(loop);
    timer->next_timeout = wtimeoutNextDeadline(timer, loop->cur_hrtime);
    heap_insert(&loop->timers, &timer->node);
    EVENT_ADD(loop, timer, cb);
    loop->ntimers++;
    return (wtimer_t *) timer;
}

wtimer_t *wtimerAdd(wloop_t *loop, wtimer_cb cb, uint32_t timeout_ms, uint32_t repeat)
{
    return wtimerAddTimeout(loop, cb, timeout_ms, repeat, false);
}

wtimer_t *wtimerAddDeadline(wloop_t *loop, wtimer_cb cb, uint32_t delay_ms)
{
    return wtimerAddTimeout(loop, cb, delay_ms, 1, true);
}

#ifdef WW_EVENT_MEMORY_TEST_SEAM
void wtimerTestMakePendingOneShot(wtimer_t *timer)
{
    assert(timer != NULL);
    assert(timer->active);
    assert(! timer->pending);
    assert(! timer->destroy);
    assert(timer->repeat == 1);
    __wtimer_del(timer);
    EVENT_PENDING(timer);
}
#endif

#ifdef WW_IDLE_TABLE_TEST_SEAM
void wtimerTestDispatchRepeating(wtimer_t *timer)
{
    assert(timer != NULL && timer->active && ! timer->destroy && ! timer->pending);
    assert(timer->repeat == INFINITE);
    wloop_t *loop = timer->loop;
    assert(loop->npendings == 0);
    EVENT_PENDING(timer);
    discard wloopProcessPendings(loop);
}
#endif

bool wtimerReset(wtimer_t *timer, uint32_t timeout_ms)
{
    if (timer == NULL || timer->quiesced)
    {
        return false;
    }
    wloop_t *loop = timer->loop;
    if (UNLIKELY(! loop->normal_admission_open))
    {
        return false;
    }
    if (timer->event_type != WEVENT_TYPE_TIMEOUT)
    {
        return false;
    }
    wtimeout_t *timeout = (wtimeout_t *) timer;
    if (timer->destroy)
    {
        loop->ntimers++;
    }
    else
    {
        heap_remove(&loop->timers, &timer->node);
    }
    if (timer->repeat == 0)
    {
        timer->repeat = 1;
    }
    if (timeout_ms > 0)
    {
        timeout->timeout = timeout_ms;
    }
    if (timeout->exact_deadline)
    {
        wloopUpdateTime(loop);
    }
    timer->next_timeout = wtimeoutNextDeadline(timeout, loop->cur_hrtime);
    heap_insert(&loop->timers, &timer->node);
    /* Dispatch may still hold its current or next pointer after this reset. */
    timer->pending_reset = timer->pending;
    EVENT_RESET(timer);
    return true;
}

wtimer_t *wtimerAddPeriod(wloop_t *loop, wtimer_cb cb, int8_t minute, int8_t hour, int8_t day, int8_t week,
                          int8_t month, uint32_t repeat)
{
    if (loop == NULL || minute > 59 || hour > 23 || day > 31 || week > 6 || month > 12)
    {
        return NULL;
    }
    if (UNLIKELY(! loop->normal_admission_open))
    {
        return NULL;
    }
    wperiod_t *timer;
    EVENTLOOP_ALLOC_SIZEOF(timer);
    timer->event_type   = WEVENT_TYPE_PERIOD;
    timer->priority     = WEVENT_HIGH_PRIORITY;
    timer->repeat       = repeat;
    timer->minute       = minute;
    timer->hour         = hour;
    timer->day          = day;
    timer->month        = month;
    timer->week         = week;
    timer->next_timeout = (uint64_t) cronNextTimeout(minute, hour, day, week, month) * 1000000;
    heap_insert(&loop->realtimers, &timer->node);
    EVENT_ADD(loop, timer, cb);
    loop->ntimers++;
    return (wtimer_t *) timer;
}

static void __wtimer_del(wtimer_t *timer)
{
    if (timer->destroy)
        return;
    if (timer->event_type == WEVENT_TYPE_TIMEOUT)
    {
        heap_remove(&timer->loop->timers, &timer->node);
    }
    else if (timer->event_type == WEVENT_TYPE_PERIOD)
    {
        heap_remove(&timer->loop->realtimers, &timer->node);
    }
    timer->loop->ntimers--;
    timer->destroy = 1;
}

static void wtimerQuiesce(wtimer_t *timer)
{
    assert(timer != NULL);
    assert(! timer->quiesced);

    if (timer->event_type == WEVENT_TYPE_TIMEOUT)
    {
        heap_remove(&timer->loop->timers, &timer->node);
    }
    else
    {
        assert(timer->event_type == WEVENT_TYPE_PERIOD);
        heap_remove(&timer->loop->realtimers, &timer->node);
    }
    timer->loop->ntimers--;
    EVENT_INACTIVE(timer);
    timer->cb       = NULL;
    timer->userdata = NULL;
    timer->quiesced = 1;
    list_add_tail(&timer->quiesced_node, &timer->loop->quiesced_timers);
}

void wtimerDelete(wtimer_t *timer)
{
    if (timer->quiesced)
    {
        list_del(&timer->quiesced_node);
        timer->quiesced = 0;
        wtimerFreeAllocation(timer);
        return;
    }
    if (! timer->active)
        return;
    __wtimer_del(timer);
    EVENT_INACTIVE(timer);
    if (! timer->pending)
    {
        wtimerFreeAllocation(timer);
    }
}

void wtimerDeleteAndClear(wtimer_t **slot)
{
    assert(slot != NULL);
    wtimer_t *timer = *slot;
    if (timer == NULL)
    {
        return;
    }

    *slot = NULL;
    weventSetUserData(timer, NULL);
    wtimerDelete(timer);
}

const char *wioGetEngine(void)
{
#ifdef EVENT_SELECT
    return "select";
#elif defined(EVENT_POLL)
    return "poll";
#elif defined(EVENT_EPOLL)
    return "epoll";
#elif defined(EVENT_KQUEUE)
    return "kqueue";
#elif defined(EVENT_IOCP)
    return "iocp";
#elif defined(EVENT_PORT)
    return "evport";
#else
    return "noevent";
#endif
}

#ifdef EVENT_IOCP
uint32_t wloopGetIocpLiveOperations(wloop_t *loop)
{
    return loop->iocp_live_operations;
}

uint32_t wloopGetIocpPostedOperations(wloop_t *loop)
{
    return loop->iocp_posted_operations;
}

uint32_t wioGetIocpLiveRecords(wio_t *io)
{
    return io->iocp_live_records;
}
#endif

static inline wio_t *__wio_get(wloop_t *loop, int fd)
{
    if (UNLIKELY(fd < 0 || fd > WIO_MAX_FD))
    {
        return NULL;
    }
    if (fd >= (int) loop->ios.maxsize)
    {
        int newsize = (int) ceil2e((unsigned int) fd);
        newsize     = max(newsize, IO_ARRAY_INIT_SIZE);
        io_array_resize(&loop->ios, newsize > fd ? newsize : 2 * fd);
    }
    return loop->ios.ptr[fd];
}

static wio_t *wioGetInternal(wloop_t *loop, int fd, bool for_cleanup)
{
    if (UNLIKELY(fd < 0 || fd > WIO_MAX_FD))
    {
        return NULL;
    }
    wio_t *io = __wio_get(loop, fd);
    // Cleanup may adopt a fresh or reused descriptor without normal admission.
    // Ordinary refusal leaves that descriptor caller-owned.
    if (! for_cleanup && ! loop->normal_admission_open && (io == NULL || io->closed))
        return NULL;
    if (io != NULL && io->closed && io->fd >= 0)
    {
        // The close callback still has access to this descriptor; do not reopen its wrapper mid-close.
        return NULL;
    }
#ifdef EVENT_IOCP
    if (io != NULL && io->closed)
#else
    if (io != NULL && io->closed && io->pending)
#endif
    {
        /*
         * A pending node belongs to the old descriptor and loop. Reinitializing
         * it here would carry stale pending membership into a new connection,
         * which SocketManager may immediately hand to another worker.
         * Retire that allocation on its original loop and give the reused fd a
         * fresh WIO. IOCP also retires closed objects with native operation roots.
         */
        wio_t *closed_io = io;
        wioFree(closed_io);
        if (loop->ios.ptr[fd] == closed_io)
        {
            loop->ios.ptr[fd] = NULL;
        }
        io = NULL;
    }
    if (io == NULL)
    {
        io = threadsafegenericpoolGetItem(getWorkerWiosPool(loop->wid));
        memoryZero(io, sizeof(wio_t));
        wioInit(io);
        io->event_type    = WEVENT_TYPE_IO;
        io->loop          = loop;
        io->io_slot       = fd;
        loop->ios.ptr[fd] = io;
    }
    if (io->fd < 0)
    {
        io->fd = fd;
    }
    assert(wioGetFD(io) == fd);

    if (! io->ready)
    {
        wioReady(io);
    }

    return io;
}

wio_t *wioGet(wloop_t *loop, int fd)
{
    return wioGetInternal(loop, fd, false);
}

static void wioRequireTransferable(const wio_t *io)
{
    if (UNLIKELY(io->closed || io->events != 0 || io->pending))
    {
        LOGF("Cannot transfer WIO fd=%d during close, with active I/O interest, or with pending dispatch", io->fd);
        abortProgramNow(1);
    }
    if (UNLIKELY(io->connect_timer || io->close_timer || io->read_timer || io->write_timer || io->keepalive_timer ||
                 io->heartbeat_timer))
    {
        LOGF("Cannot transfer WIO fd=%d while a socket timer belongs to its original loop", io->fd);
        abortProgramNow(1);
    }
#ifdef EVENT_IOCP
    // Stopping interest cannot move a socket's completion-port association to another loop.
    if (UNLIKELY(io->iocp_associated || io->iocp_live_records != 0 || io->iocp_accept_retry_timer))
    {
        LOGF("Cannot transfer WIO fd=%d with a completion-port association or outstanding IOCP work", io->fd);
        abortProgramNow(1);
    }
#endif
}

void wioDetach(wio_t *io)
{
    assert(wioGetFD(io) >= 0);
    assert(currentThreadOwnsWorker((wid_t) io->loop->wid));
    wioRequireTransferable(io);

    wloop_t *loop = io->loop;
    int      fd   = wioGetFD(io);
    assert(loop != NULL && fd < (int) loop->ios.maxsize);
    assert(io->io_slot == fd && loop->ios.ptr[fd] == io);
    loop->ios.ptr[fd] = NULL;
    io->io_slot       = -1;
}

void wioAttach(wloop_t *loop, wio_t *io)
{
    if (! currentThreadOwnsWorker((wid_t) loop->wid))
    {
        printError("wioAttach: loop wid %ld is not owned by the current worker (wid %d)",
                   loop->wid,
                   workerWIDForLog(getWID()));
        assert(false);
        // Category D: attaching an io to a loop owned by another worker is a
        // lifecycle-corruption bug; unwinding from here is not provably safe.
        abortProgramNow(1);
    }

    int fd = wioGetFD(io);
    if (UNLIKELY(fd < 0 || fd > WIO_MAX_FD))
    {
        wloge("wioAttach rejected fd=%d outside supported range 0..%d", fd, WIO_MAX_FD);
        // No array slot was acquired; io remains detached and caller-owned.
        return;
    }

    wioRequireTransferable(io);
    assert(io->io_slot == -1);
    // NOTE: wio was not freed for reused when closed, but attached wio can't be reused,
    // so we need to free it if fd exists to avoid memory leak.
    wio_t *preio = __wio_get(loop, fd);
    if (preio != NULL && preio != io)
    {
        assert(preio->closed);
        wioFree(preio);
    }

    io->loop          = loop;
    io->io_slot       = fd;
    loop->ios.ptr[fd] = io;
}

static void wioReleaseNoCloseNow(wio_t *io)
{
    if (io == NULL || io->destroy)
    {
        return;
    }

    wloop_t *loop = io->loop;
    int      fd   = io->io_slot;

#ifdef EVENT_IOCP
    /*
     * Releasing the wrapper without closing its socket is still a native-IOCP
     * finalization. Detach before cancellation and keep a stack reference until
     * timers, queued completions, and write buffers have been retired.
     */
    io->destroy                = 1;
    io->closed                 = 1;
    io->iocp_deferred_finalize = 1;
    io->iocp_close_in_progress = 1;
    if (loop != NULL && fd >= 0 && fd < (int) loop->ios.maxsize && loop->ios.ptr[fd] == io)
    {
        loop->ios.ptr[fd] = NULL;
    }
    wioIocpCancel(io, WW_RDWR, WOVERLAPPED_CANCEL_STOP);
#endif

    if (io->events != 0)
    {
        wioDel(io, WW_RDWR);
    }

#ifndef EVENT_IOCP
    if (loop != NULL && fd >= 0 && fd < (int) loop->ios.maxsize && loop->ios.ptr[fd] == io)
    {
        loop->ios.ptr[fd] = NULL;
    }
#endif

    wioDelConnectTimer(io);
    wioDelCloseTimer(io);
    wioDelReadTimer(io);
    wioDelWriteTimer(io);
    wioDelKeepaliveTimer(io);
    wioDelHeartBeatTimer(io);
    wioDone(io);
    wioReleaseFD(io, true);

    io->release_no_close = 0;
#ifdef EVENT_IOCP
    wioIocpRetireCompletedWithoutCallbacks(io);
    io->iocp_close_in_progress = 0;
    wioIocpFinalizeDeferred(io);
#else
    io->destroy = 1;
    if (! io->close_in_progress)
    {
        wioFinalizeNow(io);
    }
#endif
}

static void wioReleaseNoCloseMessageRun(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    discard worker_arg;
    discard arg2;
    discard arg3;

    wio_release_no_close_msg_t *msg = arg1;
    if (msg->detached && msg->io != NULL && msg->io->id == msg->id)
    {
        wioReleaseNoCloseNow(msg->io);
    }
    memoryFree(msg);
}

static void wioReleaseNoCloseMessageCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard reason;
    discard arg2;
    discard arg3;

    wio_release_no_close_msg_t *msg = arg1;
    if (msg->io != NULL && msg->io->id == msg->id)
    {
        if (msg->detached)
        {
            wioReleaseNoCloseNow(msg->io);
        }
        else
        {
            msg->io->release_no_close = 1;
        }
    }
    memoryFree(msg);
}

void wioReleaseNoClose(wio_t *io)
{
    if (io == NULL)
    {
        return;
    }

    wloop_t *loop        = io->loop;
    int      fd          = io->io_slot;
    bool     was_pending = io->pending;

    assert(loop != NULL);
    assert(currentThreadOwnsWorker((wid_t) loop->wid));

    if (io->events != 0)
    {
        wioDel(io, WW_RDWR);
    }

    if (was_pending)
    {
        /*
         * Removing read/write interest makes the loop skip callbacks it has not
         * entered yet, but wloopProcessPendings() may still hold this wio_t in a local
         * cur/next pointer. Defer returning the object to the pool until a later
         * worker message; worker-message cleanup releases it if shutdown drops
         * the deferred message before it runs.
         */
        /*
         * wioClose doesnt have to do this because it only has to close the socket, it is not actually freeing a wio_t,
         * so no use-after-free issue. But wioReleaseNoClose will free the wio_t, so we need to defer it to avoid
         * use-after-free issue.
         */
        wio_release_no_close_msg_t *msg = memoryAllocate(sizeof(*msg));
        *msg                            = (wio_release_no_close_msg_t) {.io = io, .id = io->id};

        if (sendWorkerMessageForceQueueWithCleanup(
                (wid_t) loop->wid, wioReleaseNoCloseMessageRun, wioReleaseNoCloseMessageCleanup, msg, NULL, NULL) ==
            kWorkerMessageSubmitAccepted)
        {
            msg->detached = true;
            if (loop != NULL && fd >= 0 && fd < (int) loop->ios.maxsize && loop->ios.ptr[fd] == io)
            {
                loop->ios.ptr[fd] = NULL;
            }
            return;
        }

        return;
    }

    if (loop != NULL && fd >= 0 && fd < (int) loop->ios.maxsize && loop->ios.ptr[fd] == io)
    {
        loop->ios.ptr[fd] = NULL;
    }
    wioReleaseNoCloseNow(io);
}

bool wioExists(wloop_t *loop, int fd)
{
    if (UNLIKELY(fd < 0 || fd > WIO_MAX_FD || fd >= (int) loop->ios.maxsize))
    {
        return false;
    }
    return loop->ios.ptr[fd] != NULL;
}

int wioAdd(wio_t *io, wio_cb cb, int events)
{
    printd("wioAdd fd=%d io->events=%d events=%d\n", wioGetFD(io), io->events, events);
    if (io->fd < 0)
    {
        return -1;
    }
#ifdef OS_WIN
    // Windows iowatcher not work on stdio
    if (wioGetFD(io) < 3)
        return -1;
#endif
    wloop_t *loop = io->loop;
    if (loop == NULL)
    {
        return -1;
    }
    if (! loop->normal_admission_open && ! wloopIOIsControl(io))
    {
        return -1;
    }
    if (! io->ready)
    {
        wioReady(io);
    }

    const int new_events = events & ~io->events;
    if (new_events != 0)
    {
        // printDebug("wioAdd: fd=%x on loop wid %d, real wid %d\n", wioGetFD(io), loop->wid, getWID());
        int add_error = iowatcherAddEvent(loop, wioGetFD(io), new_events);
        if (UNLIKELY(add_error != 0))
        {
            io->error = add_error < 0 ? -add_error : add_error;
            return add_error;
        }
        io->events |= events;
    }

    if (! io->active)
    {
        EVENT_ADD(loop, io, cb);
        loop->nios++;
    }

    if (cb)
    {
        io->cb = (wevent_cb) cb;
    }
    return 0;
}

int wioDel(wio_t *io, int events)
{
    printd("wioDel fd=%d io->events=%d events=%d\n", wioGetFD(io), io->events, events);
#ifdef OS_WIN
    // Windows iowatcher not work on stdio
    if (wioGetFD(io) < 3)
        return -1;
#endif
    if (! io->active)
        return -1;

    if (io->events & events)
    {
        // printDebug("wioDel: fd=%x on loop wid %d, real wid %d\n", wioGetFD(io), io->loop->wid, getWID());
#ifdef EVENT_IOCP
        /*
         * wioFree detaches the descriptor-table entry before closing. Native
         * cancellation must therefore use the caller's object directly rather
         * than looking it up again by a potentially reused numeric descriptor.
         */
        wioIocpCancel(io, events, WOVERLAPPED_CANCEL_STOP);
#else
        iowatcherDelEvent(io->loop, wioGetFD(io), events & io->events);
#endif
        io->events &= ~events;
    }
    if (io->events == 0)
    {
        io->loop->nios--;
        // NOTE: not EVENT_DEL, avoid free
        EVENT_INACTIVE(io);
        // Pending-list membership keeps the WIO alive until dispatch releases it.
#ifdef EVENT_IOCP
        /*
         * A matching completion may already have been dequeued before read/write
         * stop. Retire it without callbacks, but leave any generic pending-list
         * node linked and flagged. The normal pending pass owns that node and is
         * the only path allowed to release its lifetime reference.
         */
        wioIocpRetireCompletedWithoutCallbacks(io);
#endif
    }
    return 0;
}

wevent_t wioMakeDeferredEvent(const wio_t *io, wevent_cb cb)
{
    return (wevent_t) {
        .cb       = cb,
        .userdata = (void *) (intptr_t) io->io_slot,
        .privdata = (void *) (uintptr_t) io->id,
    };
}

static wio_t *wioFindOpen(wloop_t *loop, int slot, uint32_t id)
{
    if (! wioExists(loop, slot))
    {
        return NULL;
    }
    wio_t *io = loop->ios.ptr[slot];
    return wioIsOpened(io) && io->id == id ? io : NULL;
}

wio_t *wioResolveDeferredEvent(const wevent_t *ev)
{
    return wioFindOpen(ev->loop, (int) (intptr_t) ev->userdata, (uint32_t) (uintptr_t) ev->privdata);
}

static void wio_close_event_cb(wevent_t *ev)
{
    wio_t *io = wioResolveDeferredEvent(ev);
    if (io != NULL)
    {
        wioClose(io);
    }
}

int wioCloseAsync(wio_t *io)
{
    wevent_t ev = wioMakeDeferredEvent(io, wio_close_event_cb);
    return wloopPostControlEvent(io->loop, &ev) ? 0 : -1;
}

//------------------high-level apis-------------------------------------------
wio_t *wRead(wloop_t *loop, int fd, wread_cb read_cb)
{
    wio_t *io = wioGet(loop, fd);
    if (io == NULL)
        return NULL;
    if (read_cb)
    {
        io->read_cb = read_cb;
    }
    if (wioRead(io) != 0)
        return NULL;
    return io;
}

wio_t *wWrite(wloop_t *loop, int fd, sbuf_t *buf, wwrite_cb write_cb)
{
    wio_t *io = wioGet(loop, fd);
    if (io == NULL)
    {
        bufferpoolReuseBuffer(loop->bufpool, buf);
        return NULL;
    }
    if (write_cb)
    {
        io->write_cb = write_cb;
    }
    const uint32_t id = io->id;
    wioWrite(io, buf);
    return wioFindOpen(loop, fd, id);
}

wio_t *waccept(wloop_t *loop, int listenfd, waccept_cb accept_cb)
{
    wio_t *io = wioGet(loop, listenfd);
    if (io == NULL || wioIsClosed(io))
    {
        // An unregistered descriptor remains caller-owned.
        return NULL;
    }
    if (accept_cb)
    {
        io->accept_cb = accept_cb;
    }
    if (wioAccept(io) != 0)
        return NULL;
    return io;
}

wio_t *wconnect(wloop_t *loop, int connfd, wconnect_cb connect_cb)
{
    wio_t *io = wioGet(loop, connfd);
    if (io == NULL || wioIsClosed(io))
    {
        // An unregistered descriptor remains caller-owned.
        return NULL;
    }
    if (connect_cb)
    {
        io->connect_cb = connect_cb;
    }
    if (wioConnect(io) != 0)
        return NULL;
    return io;
}

void wClose(wloop_t *loop, int fd)
{
    wio_t *io = wioGetInternal(loop, fd, true);
    if (io == NULL)
        return;
    wioClose(io);
}

wio_t *wRecv(wloop_t *loop, int connfd, wread_cb read_cb)
{
    // wio_t* io = wioGet(loop, connfd);
    // assert(io != NULL);
    // io->recv = 1;
    // if (io->io_type != WIO_TYPE_SSL) {
    // io->io_type = WIO_TYPE_TCP;
    //}
    return wRead(loop, connfd, read_cb);
}

wio_t *wSend(wloop_t *loop, int connfd, sbuf_t *buf, wwrite_cb write_cb)
{
    // wio_t* io = wioGet(loop, connfd);
    // assert(io != NULL);
    // io->send = 1;
    // if (io->io_type != WIO_TYPE_SSL) {
    // io->io_type = WIO_TYPE_TCP;
    //}
    return wWrite(loop, connfd, buf, write_cb);
}

wio_t *wRecvFrom(wloop_t *loop, int sockfd, wread_cb read_cb)
{
    // wio_t* io = wioGet(loop, sockfd);
    // assert(io != NULL);
    // io->recvfrom = 1;
    // io->io_type = WIO_TYPE_UDP;
    return wRead(loop, sockfd, read_cb);
}

wio_t *wSendTo(wloop_t *loop, int sockfd, sbuf_t *buf, wwrite_cb write_cb)
{
    // wio_t* io = wioGet(loop, sockfd);
    // assert(io != NULL);
    // io->sendto = 1;
    // io->io_type = WIO_TYPE_UDP;
    return wWrite(loop, sockfd, buf, write_cb);
}

//-----------------top-level apis---------------------------------------------
static bool wioApplySocketOptions(int sockfd, const char *interface_name, int fwmark)
{
    if (socketOptionBindToDevice(sockfd, interface_name) != 0)
    {
        const int error = socketERRNO();
        printError("socket setup rejected: interface binding failed (fd=%d, error=%d)", sockfd, error);
        return false;
    }

    if (fwmark >= 0 && socketOptionSetFwMark(sockfd, fwmark) != 0)
    {
        const int error = socketERRNO();
        printError("socket setup rejected: SO_MARK failed (fd=%d, fwmark=%d, error=%d)", sockfd, fwmark, error);
        return false;
    }

    return true;
}

static wio_t *adoptSocket(wloop_t *loop, int fd)
{
    wio_t *io = wioGet(loop, fd);
    if (io == NULL)
        closesocket(fd);
    return io != NULL && ! wioIsClosed(io) ? io : NULL;
}

static wio_t *createSocketWithOptions(wloop_t *loop, const char *host, int port, wio_type_e type, wio_side_e side,
                                      const char *interface_name, int fwmark, bool listener_packet_info)
{
    int sock_type = (type & WIO_TYPE_SOCK_STREAM)  ? SOCK_STREAM
                    : (type & WIO_TYPE_SOCK_DGRAM) ? SOCK_DGRAM
                    : (type & WIO_TYPE_SOCK_RAW)   ? SOCK_RAW
                                                   : -1;
    if (sock_type == -1)
        return NULL;
    sockaddr_u addr;
    memoryZero(&addr, sizeof(addr));
    int ret = sockaddrSetIpAddressPort(&addr, host, port);

    if (ret != 0)
    {
        printError("socket setup rejected: address resolution failed (port=%d, resolver_error=%d)", port, ret);
        return NULL;
    }
    int sockfd = socketToFd(socket(addr.sa.sa_family, sock_type, 0));

    if (sockfd < 0)
    {
        const int error = socketERRNO();
        printError("socket creation failed (family=%d, type=%d, error=%d)", addr.sa.sa_family, sock_type, error);
        return NULL;
    }

    if (! wioApplySocketOptions(sockfd, interface_name, fwmark))
    {
        closesocket(sockfd);
        return NULL;
    }

    wio_t *io = NULL;
    if (side == WIO_SERVER_SIDE)
    {
        socketOptionServerAddressUse(sockfd);
        ip_addr_t  local_ip;
        const bool track =
            listener_packet_info && sockaddrToNormalizedIpAddr(&addr, &local_ip) && ipAddrIsWildcard(&local_ip);
        if (addr.sa.sa_family == AF_INET6)
        {
#ifdef OS_NETBSD
            if (track && IN6_IS_ADDR_UNSPECIFIED(&addr.sin6.sin6_addr))
            {
                // SocketManager opens a companion IPv4 socket for this logical listener.
                if (ipV6Only(sockfd, 1) != 0)
                {
                    printError("socket setup rejected: could not select IPv6-only UDP (fd=%d, error=%d)",
                               sockfd,
                               socketERRNO());
                    closesocket(sockfd);
                    return NULL;
                }
            }
            else
#endif
                ipV6Only(sockfd, 0);
        }
        if (track)
        {
            // Packet info must already be active when bind makes the socket reachable.
            io = adoptSocket(loop, sockfd);
            if (io == NULL)
                return NULL;
            wioSetLocaladdr(io, &addr.sa, (int) sockaddrLen(&addr));
            if (! wioEnableDatagramLocalAddress(io))
            {
                printError(
                    "socket setup rejected: could not enable UDP packet info (fd=%d, error=%d)", sockfd, socketERRNO());
                wioClose(io);
                return NULL;
            }
        }
        if (bind(sockfd, &addr.sa, sockaddrLen(&addr)) < 0)
        {
            const int error = socketERRNO();
            printError("socket setup rejected: bind failed (fd=%d, port=%d, error=%d)", sockfd, port, error);
            if (io != NULL)
                wioClose(io);
            else
                closesocket(sockfd);
            return NULL;
        }
        if (sock_type == SOCK_STREAM)
        {
            if (listen(sockfd, SOMAXCONN) < 0)
            {
                const int error = socketERRNO();
                printError(
                    "socket setup rejected: listen failed (fd=%d, backlog=%d, error=%d)", sockfd, SOMAXCONN, error);
                closesocket(sockfd);
                return NULL;
            }
        }
    }
    if (io == NULL)
        io = adoptSocket(loop, sockfd);
    if (io == NULL)
        return NULL;
    io->io_type = type;
    if (side == WIO_SERVER_SIDE)
    {
        wioSetLocaladdr(io, &addr.sa, (int) sockaddrLen(&addr));
        io->priority = WEVENT_HIGH_PRIORITY;
    }
    else
    {
        wioSetPeerAddr(io, &addr.sa, (int) sockaddrLen(&addr));
    }
    return io;
}

wio_t *wioCreateSocketWithOptions(wloop_t *loop, const char *host, int port, wio_type_e type, wio_side_e side,
                                  const char *interface_name, int fwmark)
{
    return createSocketWithOptions(loop, host, port, type, side, interface_name, fwmark, false);
}

wio_t *wioCreateSocket(wloop_t *loop, const char *host, int port, wio_type_e type, wio_side_e side)
{
    return wioCreateSocketWithOptions(loop, host, port, type, side, NULL, -1);
}

wio_t *wloopCreateTcpServerWithOptions(wloop_t *loop, const char *host, int port, waccept_cb accept_cb,
                                       const char *interface_name, int fwmark)
{
    wio_t *io = wioCreateSocketWithOptions(loop, host, port, WIO_TYPE_TCP, WIO_SERVER_SIDE, interface_name, fwmark);
    if (io == NULL)
        return NULL;
    wioSetCallBackAccept(io, accept_cb);
    if (wioAccept(io) != 0)
        return NULL;
    return io;
}

wio_t *wloopCreateTcpServer(wloop_t *loop, const char *host, int port, waccept_cb accept_cb)
{
    return wloopCreateTcpServerWithOptions(loop, host, port, accept_cb, NULL, -1);
}

wio_t *wloopCreateTcpClient(wloop_t *loop, const char *host, int port, wconnect_cb connect_cb, wclose_cb close_cb)
{
    wio_t *io = wioCreateSocket(loop, host, port, WIO_TYPE_TCP, WIO_CLIENT_SIDE);
    if (io == NULL)
        return NULL;
    wioSetCallBackConnect(io, connect_cb);
    wioSetCallBackClose(io, close_cb);
    if (wioConnect(io) != 0)
        return NULL;
    return io;
}

wio_t *wloopCreateUdpServer(wloop_t *loop, const char *host, int port)
{
    return wloopCreateUdpServerWithOptions(loop, host, port, NULL, -1);
}

wio_t *wloopCreateUdpServerWithOptions(wloop_t *loop, const char *host, int port, const char *interface_name,
                                       int fwmark)
{
    return wloopCreateUdpServerWithBufferOptions(
        loop, host, port, interface_name, fwmark, kDefaultLargeSocketBufferSize, kDefaultLargeSocketBufferSize);
}

static wio_t *createUdpServer(wloop_t *loop, const char *host, int port, const char *interface_name, int fwmark,
                              int send_buffer_size, int recv_buffer_size, bool listener_packet_info)
{
    wio_t *io = createSocketWithOptions(
        loop, host, port, WIO_TYPE_UDP, WIO_SERVER_SIDE, interface_name, fwmark, listener_packet_info);
    if (io == NULL)
    {
        return NULL;
    }

    if (! socketOptionApplySendBuffer(wioGetFD(io), send_buffer_size))
    {
        const int error = socketERRNO();
        printError("closing UDP socket: SO_SNDBUF failed (fd=%d, requested_bytes=%d, error=%d)",
                   wioGetFD(io),
                   send_buffer_size,
                   error);
        wioClose(io);
        return NULL;
    }

    if (! socketOptionApplyRecvBuffer(wioGetFD(io), recv_buffer_size))
    {
        const int error = socketERRNO();
        printError("closing UDP socket: SO_RCVBUF failed (fd=%d, requested_bytes=%d, error=%d)",
                   wioGetFD(io),
                   recv_buffer_size,
                   error);
        wioClose(io);
        return NULL;
    }

    return io;
}

wio_t *wloopCreateUdpServerWithBufferOptions(wloop_t *loop, const char *host, int port, const char *interface_name,
                                             int fwmark, int send_buffer_size, int recv_buffer_size)
{
    return createUdpServer(loop, host, port, interface_name, fwmark, send_buffer_size, recv_buffer_size, false);
}

wio_t *wloopCreateUdpListener(wloop_t *loop, const char *host, int port, const char *interface_name, int fwmark,
                              int send_buffer_size, int recv_buffer_size)
{
    return createUdpServer(loop, host, port, interface_name, fwmark, send_buffer_size, recv_buffer_size, true);
}

wio_t *wloopCreateUdpClient(wloop_t *loop, const char *host, int port)
{
    wio_t *io = wioCreateSocket(loop, host, port, WIO_TYPE_UDP, WIO_CLIENT_SIDE);
    if (io == NULL)
    {
        return NULL;
    }

    if (! socketOptionApplySendBuffer(wioGetFD(io), kDefaultLargeSocketBufferSize))
    {
        const int error = socketERRNO();
        printError("closing UDP socket: SO_SNDBUF failed (fd=%d, requested_bytes=%d, error=%d)",
                   wioGetFD(io),
                   kDefaultLargeSocketBufferSize,
                   error);
        wioClose(io);
        return NULL;
    }

    if (! socketOptionApplyRecvBuffer(wioGetFD(io), kDefaultLargeSocketBufferSize))
    {
        const int error = socketERRNO();
        printError("closing UDP socket: SO_RCVBUF failed (fd=%d, requested_bytes=%d, error=%d)",
                   wioGetFD(io),
                   kDefaultLargeSocketBufferSize,
                   error);
        wioClose(io);
        return NULL;
    }

    return io;
}
