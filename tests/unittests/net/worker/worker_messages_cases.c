/* Profile queue construction, first-wake admission, immediate/timed messages, local-batch FIFO/fairness and
 * fork-isolated quiescence/cancellation. CTest: waterwall.worker_context_helpers_unit; see the driver for ordering and
 * CLI. */
#include "fixtures/managed_lines.h"
#include "worker_fixture.h"

/* One wake spans several copies from both raw queues and one worker batch.
 * A failed successor wake takes the deferred path for the last two messages. */
enum
{
    kBoundaryRawCount = 70
};

typedef struct
{
    line_t  *line;
    unsigned controls, messages, customs, reversals;
    bool     in_message, next_root;
} batch_boundary_t;

static void batchReverse(tunnel_t *owner, line_t *line)
{
    batch_boundary_t *probe = tunnelGetState(owner);
    require(line == probe->line && currentThreadOwnsWorker(0) && wloopCurrentThreadInNormalCallback(getWorkerLoop(0)),
            "reversal lost the owner or normal loop authority");
    require(! probe->in_message && probe->customs == kBoundaryRawCount &&
                probe->messages ==
                    (probe->reversals == 0 ? kWorkerMessageDrainBatchSize : kWorkerMessageDrainBatchSize + 2),
            "reversal interrupted the captured wake or retry batch");
    ++probe->reversals;
}

static void batchForward(tunnel_t *peer, line_t *line)
{
    batch_boundary_t *probe = tunnelGetState(peer->prev);
    require(probe->in_message, "idle same-direction forward was delayed");
    tunnelPrevDownstreamEst(peer, line);
}

static input_result_t batchPayload(tunnel_t *peer, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    require(sbufGetLength(buf) == 1 && sbufGetRawPtr(buf)[0] == 1, "incorrect batch marker");
    lineReuseBuffer(line, buf);
    batchForward(peer, line);
    return kInputReady;
}

static void batchFinish(tunnel_t *peer, line_t *line)
{
    require(lineTunnelIsAttached(line, peer), "missing batch peer");
}

static void batchControl(wevent_t *event)
{
    batch_boundary_t *probe = event->userdata;
    require(! wloopCurrentThreadInNormalCallback(event->loop) && ! probe->messages && ! probe->customs,
            "control event inherited normal authority or ran after a message");
    ++probe->controls;
}

static void batchCustom(wevent_t *event)
{
    batch_boundary_t *probe = event->userdata;
    require(wloopCurrentThreadInNormalCallback(event->loop) && ! probe->reversals &&
                probe->messages == kWorkerMessageDrainBatchSize,
            "a queued reversal overtook the rest of the custom-event wake");
    ++probe->customs;
}

static void batchMessage(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t         *worker = worker_arg;
    tunnel_t         *owner  = arg1;
    batch_boundary_t *probe  = tunnelGetState(owner);
    discard           arg2;
    discard           arg3;
    require(worker == getWorker(0) && wloopCurrentThreadInNormalCallback(worker->loop) &&
                probe->controls == kBoundaryRawCount,
            "message lost its captured wake or owner");
    const unsigned index = probe->messages++;
    probe->in_message    = true;
    if (index == 0)
        tunnelNextUpstreamInit(owner, probe->line);
    else if (index == kWorkerMessageDrainBatchSize)
    {
        sbuf_t *marker                     = bufferpoolGetSmallBuffer(lineGetBufferPool(probe->line));
        *sbufAppendSpaceInPlace(marker, 1) = 1;
        tunnelNextUpstreamPayload(owner, probe->line, marker);
    }
    require(probe->reversals == index / kWorkerMessageDrainBatchSize && lineRunnableEventCount(probe->line) == 1,
            "queued callback ran between worker messages");
    probe->in_message = false;
}

static void batchNextRoot(void *userdata)
{
    batch_boundary_t *probe = userdata;
    require(probe->reversals == 1 && ! lineRunnableEventCount(probe->line),
            "first reversal missed the next independent callback");
    probe->next_root = true;
}

void testWorkerMessageTunnelBoundary(void)
{
    tunnel_t *owner = tunnelCreate(NULL, sizeof(batch_boundary_t), 0);
    tunnel_t *peer  = tunnelCreate(NULL, 0, 0);
    require(owner != NULL && peer != NULL, "batch tunnels");
    tunnelBind(owner, peer);
    owner->fnEstD                = batchReverse;
    peer->fnInitU                = batchForward;
    peer->fnPayloadU             = batchPayload;
    peer->fnFinishU              = batchFinish;
    tunnel_t         *slots[]    = {owner, peer};
    tunnel_chain_t   *chain      = twfChainCreate(slots, 2, false);
    batch_boundary_t *probe      = tunnelGetState(owner);
    probe->line                  = twfObservedLine(owner);
    wloop_t         *loop        = getWorkerLoop(0);
    wloop_deferred_t independent = {0};
    require(wloopDefer(loop, &independent, batchNextRoot, probe), "separate root after wake");
    for (unsigned i = 0; i < kWorkerMessageDrainBatchSize + 2; ++i)
        require(sendWorkerMessageForceQueueWithCleanup(0, batchMessage, NULL, owner, NULL, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "enqueue batch message");
    for (unsigned i = 0; i < kBoundaryRawCount; ++i)
    {
        wevent_t ev = {.cb = batchControl, .userdata = probe};
        require(wloopPostControlEvent(loop, &ev), "enqueue control");
        ev.cb = batchCustom;
        require(wloopPostEvent(loop, &ev), "enqueue custom");
    }
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    atomicStoreExplicit(&g_fail_wakeup_post, true, memory_order_release);
#endif
    require(wloopProcessEvents(loop, 0) >= 0 && probe->next_root && probe->reversals == 1,
            "first wake did not settle once");
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    atomicStoreExplicit(&g_fail_wakeup_post, false, memory_order_release);
#endif
    require(wloopProcessEvents(loop, 0) >= 0 && probe->reversals == 2 && ! lineRunnableEventCount(probe->line),
            "retry did not settle the second reversal once");
    tunnelCloseFrom(owner, probe->line);
    require(! lineIsAlive(probe->line), "closing edge retained the batch line");
    twfReleaseObservedLine(probe->line);
    twfChainDestroy(chain);
    tunnelDestroy(peer);
    tunnelDestroy(owner);
}

void testWorkerMessageInitialCapacity(void)
{
    const uint32_t saved_profile = RAM_PROFILE;
    const struct
    {
        uint32_t profile;
        size_t   capacity;
    } cases[] = {
        {kRamProfileS1Memory, 511},
        {kRamProfileS2Memory, 511},
        {kRamProfileM1Memory, 511},
        {kRamProfileM2Memory, 511},
        {kRamProfileL1Memory, 2047},
        {kRamProfileL2Memory, 2047},
    };
    worker_t worker = {0};
    mutexInit(&worker.control_mutex);

    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        GSTATE.ram_profile = cases[i].profile;
        workerMessagesInit(&worker);
        require(workerMessagesTestQueueCapacity(&worker) == cases[i].capacity,
                "initial message queue capacity does not match its RAM profile");
        require(! atomicLoadExplicit(&worker.message_admission_open, memory_order_acquire),
                "reserving a message queue opened admission");
        workerMessagesDestroy(&worker);
    }

    mutexDestroy(&worker.control_mutex);
    GSTATE.ram_profile = saved_profile;
}

typedef struct message_probe_s
{
    atomic_int ran;
    atomic_int cleaned;
} message_probe_t;

static message_probe_t g_probe;

static void probeCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t *worker = worker_arg;
    discard   arg1;
    discard   arg2;
    discard   arg3;

    require(currentThreadOwnsWorker(worker->wid), "message ran outside its receiving worker");
    atomicAddExplicit(&g_probe.ran, 1, memory_order_relaxed);
}

static void probeCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard reason;
    discard arg1;
    discard arg2;
    discard arg3;

    atomicAddExplicit(&g_probe.cleaned, 1, memory_order_relaxed);
}

static void probeReset(void)
{
    atomicStoreRelaxed(&g_probe.ran, 0);
    atomicStoreRelaxed(&g_probe.cleaned, 0);
}

static int probeRuns(void)
{
    return (int) atomicLoadExplicit(&g_probe.ran, memory_order_relaxed);
}

static int probeCleanups(void)
{
    return (int) atomicLoadExplicit(&g_probe.cleaned, memory_order_relaxed);
}

void testTransactionalEnqueueFailureStages(void)
{
    probeReset();
    workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    require(sendWorkerMessageForceQueueWithCleanup(1, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitRejectedCleanupRan,
            "first wake failure did not report synchronous cleanup");
    require(probeRuns() == 0 && probeCleanups() == 1, "failed first wake did not clean up exactly once");

    probeReset();
    workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    require(sendWorkerMessageForceQueueRetainOnRefusal(1, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitRejectedCallerRetains,
            "first wake failure did not return ownership to the caller");
    require(probeRuns() == 0 && probeCleanups() == 0, "failed first wake took caller-owned arguments");

    // Worker 0 only drains when stepped here. The second post shares the first wake,
    // leaving the injected failure for the next submission to an idle queue.
    require(sendWorkerMessageForceQueueWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue the first message");
    workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    require(sendWorkerMessageForceQueueWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "a second message needed another wake before the first drain");
    require(probeRuns() == 0 && probeCleanups() == 0, "queued messages settled before the first drain");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && probeRuns() == 2 && probeCleanups() == 0,
            "one wake did not deliver both queued messages");

    // Repeat the exact refused value. It must settle once for each submission.
    require(sendWorkerMessageForceQueueWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitRejectedCleanupRan,
            "the next first wake missed its injected failure");
    require(probeRuns() == 2 && probeCleanups() == 1, "the refused message did not settle synchronously");
    require(sendWorkerMessageForceQueueWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "an identical message was refused after a failed first wake");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && probeRuns() == 3 && probeCleanups() == 1,
            "the refused and accepted copies did not settle exactly once each");
}

static void messagePoolTransferCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t       *worker = worker_arg;
    discard         arg3;
    generic_pool_t *pool = worker->message_pool;
    require(currentThreadOwnsWorker(1) && pool != NULL, "message record reached the wrong cache owner");
    const uint32_t expected_len = pool->len > pool->free_threshold ? pool->len - pool->cap / 2 : pool->len;
    workerMessagePoolRelease(arg1);
    require(pool->len == expected_len + 1, "cross-worker return did not enter the receiving worker's cache");
    void *reused = workerMessagePoolAcquire(sizeof(worker_msg_t));
    require(reused == arg1, "receiving worker did not reuse the transferred message record");
    workerMessagePoolRelease(reused);
    atomicStoreExplicit((atomic_bool *) arg2, true, memory_order_release);
}

void testWorkerMessagePoolCrossWorkerReturn(void)
{
    void          *record     = workerMessagePoolAcquire(sizeof(worker_msg_t));
    const uint32_t source_len = getWorker(0)->message_pool->len;
    atomic_bool    complete;
    atomic_init(&complete, false);
    require(sendWorkerMessageForceQueueWithCleanup(1, messagePoolTransferCallback, NULL, record, &complete, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue a pooled record to another worker");
    waitForAtomicBool(&complete, "cross-worker message record did not settle");
    require(getWorker(0)->message_pool->len == source_len, "receiver returned a record into its source worker's cache");
}

#ifdef WW_WORKER_MESSAGE_LINK_WRAP
static void testTimedDispatchRequestFinishesTurn(void)
{
    probeReset();
    const uint32_t timers_before = getWorkerLoop(0)->ntimers;
    atomicStoreExplicit(&g_quiesce_during_timed_dispatch, true, memory_order_release);
    require(sendWorkerMessageTimedWithCleanup(0, probeCallback, probeCleanup, 1U, NULL, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to arm the timed dispatch quiescence fixture");

    wwSleepMS(2);
    for (uint32_t attempt = 0; attempt < 100U && probeRuns() == 0; ++attempt)
    {
        discard wloopProcessEvents(getWorkerLoop(0), 0);
    }

    require(probeRuns() == 1, "stop request interrupted the admitted timed task");
    require(probeCleanups() == 0, "completed timed task also ran cancellation cleanup");
    require(getWorkerLoop(0)->ntimers == timers_before, "final-turn timed task retained its one-shot timer");
    discard wloopProcessEvents(getWorkerLoop(0), 0);
    require(wloopIsQuiescing(getWorkerLoop(0)), "next owner checkpoint did not observe the timed-task stop request");
}

#if defined(HAS_UNIX_FORK)
void testTimedDispatchRequestInIsolatedProcess(void)
{
    pid_t pid = fork();
    require(pid >= 0, "fork failed for timed dispatch quiescence case");
    if (pid == 0)
    {
        initTestGlobalState();
        testTimedDispatchRequestFinishesTurn();
        shutdownTestGlobalState();
        _Exit(0);
    }

    int status = 0;
    require(waitpid(pid, &status, 0) == pid, "waitpid failed for timed dispatch quiescence case");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "timed dispatch quiescence child failed");
}
#endif
#endif

typedef enum
{
    kWorkerMessageBatchBlocker = 1,
    kWorkerMessageBatchA,
    kWorkerMessageBatchB,
    kWorkerMessageBatchUnrelated,
    kWorkerMessageBatchC,
} worker_message_batch_event_e;

typedef struct worker_message_batch_probe_s
{
    atomic_bool release_blocker;
    atomic_bool blocker_entered;
    atomic_bool complete;
    uint32_t    count;
    uint8_t     order[5];
} worker_message_batch_probe_t;

static void workerMessageBatchRecord(worker_message_batch_probe_t *probe, worker_message_batch_event_e event)
{
    require(probe->count < ARRAY_SIZE(probe->order), "worker-message batch fixture recorded too many callbacks");
    probe->order[probe->count++] = (uint8_t) event;
}

static void workerMessageBatchBlocker(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                     *worker = worker_arg;
    worker_message_batch_probe_t *probe  = arg1;
    discard                       arg2;
    discard                       arg3;

    require(worker->wid == 1, "worker-message batch blocker ran on the wrong worker");
    workerMessageBatchRecord(probe, kWorkerMessageBatchBlocker);
    atomicStoreExplicit(&probe->blocker_entered, true, memory_order_release);
    while (! atomicLoadExplicit(&probe->release_blocker, memory_order_acquire))
    {
        YIELD_THREAD();
    }
}

static void workerMessageBatchCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                          *worker = worker_arg;
    worker_message_batch_probe_t      *probe  = arg1;
    const worker_message_batch_event_e event  = (worker_message_batch_event_e) (uintptr_t) arg2;
    discard                            arg3;

    require(worker->wid == 1, "worker-message batch callback ran on the wrong worker");
    workerMessageBatchRecord(probe, event);
    if (event == kWorkerMessageBatchA)
    {
        require(sendWorkerMessageForceQueueWithCleanup(worker->wid,
                                                       workerMessageBatchCallback,
                                                       NULL,
                                                       probe,
                                                       (void *) (uintptr_t) kWorkerMessageBatchC,
                                                       NULL) == kWorkerMessageSubmitAccepted,
                "recursive worker-message batch callback was not accepted");
    }
    else if (event == kWorkerMessageBatchC)
    {
        atomicStoreExplicit(&probe->complete, true, memory_order_release);
    }
}

static void workerMessageBatchUnrelatedEvent(wevent_t *event)
{
    worker_message_batch_probe_t *probe = event->userdata;
    require(currentThreadOwnsWorker(1), "unrelated batch-fairness event ran on the wrong worker");
    workerMessageBatchRecord(probe, kWorkerMessageBatchUnrelated);
}

static size_t workerMessageBatchFind(const worker_message_batch_probe_t *probe, worker_message_batch_event_e event)
{
    for (size_t i = 0; i < probe->count; ++i)
    {
        if (probe->order[i] == (uint8_t) event)
        {
            return i;
        }
    }
    return SIZE_MAX;
}

void testWorkerMessageBatchOrderingAndFairness(void)
{
    worker_message_batch_probe_t probe;
    memoryZero(&probe, sizeof(probe));
    atomic_init(&probe.release_blocker, false);
    atomic_init(&probe.blocker_entered, false);
    atomic_init(&probe.complete, false);

    require(sendWorkerMessageForceQueueWithCleanup(1, workerMessageBatchBlocker, NULL, &probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to install the worker-message batch blocker");
    waitForAtomicBool(&probe.blocker_entered, "worker-message batch blocker did not start");

    require(sendWorkerMessageForceQueueWithCleanup(
                1, workerMessageBatchCallback, NULL, &probe, (void *) (uintptr_t) kWorkerMessageBatchA, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue worker-message batch A");
    require(sendWorkerMessageForceQueueWithCleanup(
                1, workerMessageBatchCallback, NULL, &probe, (void *) (uintptr_t) kWorkerMessageBatchB, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue worker-message batch B");

    wevent_t unrelated;
    memoryZero(&unrelated, sizeof(unrelated));
    unrelated.cb       = workerMessageBatchUnrelatedEvent;
    unrelated.userdata = &probe;
    require(wloopPostEvent(getWorkerLoop(1), &unrelated), "failed to post the worker-message fairness event");

    atomicStoreExplicit(&probe.release_blocker, true, memory_order_release);
    waitForAtomicBool(&probe.complete, "recursive worker-message batch callback did not complete");

    require(probe.count == ARRAY_SIZE(probe.order), "worker-message batch fixture lost or duplicated a callback");
    const size_t a               = workerMessageBatchFind(&probe, kWorkerMessageBatchA);
    const size_t b               = workerMessageBatchFind(&probe, kWorkerMessageBatchB);
    const size_t c               = workerMessageBatchFind(&probe, kWorkerMessageBatchC);
    const size_t unrelated_index = workerMessageBatchFind(&probe, kWorkerMessageBatchUnrelated);
    require(a < b && b < c, "recursive worker-message FIFO ordering was not preserved");
    require(unrelated_index < c,
            "a sustained worker-message drain did not yield to the unrelated custom event before recursive work");
}

enum
{
    kWorkerMessageFullBatchRecords = kWorkerMessageDrainBatchSize * 2U + 7U,
};

typedef struct worker_message_full_batch_probe_s
{
    atomic_bool release_blocker;
    atomic_bool blocker_entered;
    atomic_bool complete;
    atomic_bool order_failed;
    atomic_uint callbacks;
    atomic_uint next_sequence;
    atomic_uint unrelated_after;
    uint32_t    total;
} worker_message_full_batch_probe_t;

static void workerMessageFullBatchBarrier(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t    *worker   = worker_arg;
    atomic_bool *complete = arg1;
    discard      arg2;
    discard      arg3;

    require(worker->wid == 1, "worker-message full-batch barrier ran on the wrong worker");
    atomicStoreExplicit(complete, true, memory_order_release);
}

static void workerMessageWaitForTargetDrain(void)
{
    atomic_bool complete;
    atomic_init(&complete, false);
    require(sendWorkerMessageForceQueueWithCleanup(1, workerMessageFullBatchBarrier, NULL, &complete, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue the worker-message full-batch barrier");
    waitForAtomicBool(&complete, "worker-message full-batch barrier did not run");
}

static void workerMessageFullBatchBlocker(wevent_t *event)
{
    worker_message_full_batch_probe_t *probe = event->userdata;

    require(currentThreadOwnsWorker(1), "worker-message full-batch blocker ran on the wrong worker");
    atomicStoreExplicit(&probe->blocker_entered, true, memory_order_release);
    while (! atomicLoadExplicit(&probe->release_blocker, memory_order_acquire))
    {
        YIELD_THREAD();
    }
}

static void workerMessageFullBatchCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                          *worker   = worker_arg;
    worker_message_full_batch_probe_t *probe    = arg1;
    const uint32_t                     sequence = (uint32_t) (uintptr_t) arg2;
    discard                            arg3;

    require(worker->wid == 1, "worker-message full-batch callback ran on the wrong worker");
    const uint32_t expected = atomicAddExplicit(&probe->next_sequence, 1, memory_order_relaxed);
    if (expected != sequence)
    {
        atomicStoreExplicit(&probe->order_failed, true, memory_order_release);
    }
    const uint32_t callbacks = atomicAddExplicit(&probe->callbacks, 1, memory_order_acq_rel) + 1U;
    if (callbacks == probe->total)
    {
        atomicStoreExplicit(&probe->complete, true, memory_order_release);
    }
}

static void workerMessageFullBatchUnrelatedEvent(wevent_t *event)
{
    worker_message_full_batch_probe_t *probe = event->userdata;
    require(currentThreadOwnsWorker(1), "worker-message full-batch unrelated event ran on the wrong worker");
    atomicStoreExplicit(
        &probe->unrelated_after, atomicLoadExplicit(&probe->callbacks, memory_order_acquire), memory_order_release);
}

static void workerMessageFullBatchPrepare(worker_message_full_batch_probe_t *probe)
{
    memoryZero(probe, sizeof(*probe));
    atomic_init(&probe->release_blocker, false);
    atomic_init(&probe->blocker_entered, false);
    atomic_init(&probe->complete, false);
    atomic_init(&probe->order_failed, false);
    atomic_init(&probe->callbacks, 0);
    atomic_init(&probe->next_sequence, 0);
    atomic_init(&probe->unrelated_after, UINT_MAX);
    probe->total = kWorkerMessageFullBatchRecords;

    wevent_t blocker;
    memoryZero(&blocker, sizeof(blocker));
    blocker.cb       = workerMessageFullBatchBlocker;
    blocker.userdata = probe;
    require(wloopPostEvent(getWorkerLoop(1), &blocker), "failed to queue the worker-message full-batch blocker");
    waitForAtomicBool(&probe->blocker_entered, "worker-message full-batch blocker did not start");

    for (uint32_t sequence = 0; sequence < probe->total; ++sequence)
    {
        require(sendWorkerMessageForceQueueWithCleanup(
                    1, workerMessageFullBatchCallback, NULL, probe, (void *) (uintptr_t) sequence, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "failed to queue a worker-message full-batch record");
    }
}

void testWorkerMessageFullBatchFifoAndFairness(void)
{
    workerMessageWaitForTargetDrain();

    worker_message_full_batch_probe_t probe;
    workerMessageFullBatchPrepare(&probe);

    wevent_t unrelated;
    memoryZero(&unrelated, sizeof(unrelated));
    unrelated.cb       = workerMessageFullBatchUnrelatedEvent;
    unrelated.userdata = &probe;
    require(wloopPostEvent(getWorkerLoop(1), &unrelated), "failed to post full-batch unrelated event");

    atomicStoreExplicit(&probe.release_blocker, true, memory_order_release);
    waitForAtomicBool(&probe.complete, "worker-message full-batch records did not complete");

    require(! atomicLoadExplicit(&probe.order_failed, memory_order_acquire),
            "worker-message FIFO order changed across a full drain batch boundary");
    require(atomicLoadExplicit(&probe.callbacks, memory_order_acquire) == probe.total,
            "worker-message full-batch fixture lost or duplicated a record");
    const uint32_t unrelated_after = atomicLoadExplicit(&probe.unrelated_after, memory_order_acquire);
    require(unrelated_after >= kWorkerMessageDrainBatchSize && unrelated_after < probe.total,
            "an unrelated event did not run between full worker-message drain batches");
}

#ifdef WW_WORKER_MESSAGE_LINK_WRAP
void testWorkerMessageHardSuccessorWakeFallback(void)
{
    workerMessageWaitForTargetDrain();

    worker_message_full_batch_probe_t probe;
    workerMessageFullBatchPrepare(&probe);

    wevent_t unrelated;
    memoryZero(&unrelated, sizeof(unrelated));
    unrelated.cb       = workerMessageFullBatchUnrelatedEvent;
    unrelated.userdata = &probe;
    require(wloopPostEvent(getWorkerLoop(1), &unrelated), "failed to post the wake-fallback fairness event");

    /* A failed successor wake preserves the backlog through a deferred
     * next-turn continuation, giving unrelated work and stop checks a turn. */
    atomicStoreExplicit(&g_fail_wakeup_post, true, memory_order_release);
    atomicStoreExplicit(&probe.release_blocker, true, memory_order_release);
    waitForAtomicBool(&probe.complete, "hard successor-wake fallback did not settle all accepted messages");
    atomicStoreExplicit(&g_fail_wakeup_post, false, memory_order_release);

    require(! atomicLoadExplicit(&probe.order_failed, memory_order_acquire),
            "hard successor-wake fallback changed worker-message FIFO order");
    require(atomicLoadExplicit(&probe.callbacks, memory_order_acquire) == probe.total,
            "hard successor-wake fallback lost or duplicated an accepted record");
    require(atomicLoadExplicit(&probe.unrelated_after, memory_order_acquire) == kWorkerMessageDrainBatchSize,
            "hard successor-wake fallback continued draining without yielding its bounded batch");
}
#endif

#if defined(HAS_UNIX_FORK)
typedef struct foreign_message_probe_s
{
    worker_message_submit_result_e result;
    worker_message_cancel_reason_e reason;
    unsigned int                   callbacks;
    unsigned int                   cleanups;
    bool                           timed;
    bool                           retain;
    bool                           fail_wake;
} foreign_message_probe_t;

static void foreignMessageCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                *worker = worker_arg;
    foreign_message_probe_t *probe  = arg1;
    discard                  arg2;
    discard                  arg3;

    require(worker->wid == 0 && currentThreadOwnsWorker(0), "foreign message ran on the wrong worker");
    ++probe->callbacks;
}

static void foreignMessageCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    foreign_message_probe_t *probe = arg1;
    discard                  arg2;
    discard                  arg3;
    probe->reason = reason;
    ++probe->cleanups;
}

static WTHREAD_ROUTINE(foreignMessagePoster)
{
    foreign_message_probe_t *probe = userdata;
    require(getWID() == kInvalidWID, "foreign poster inherited an event-worker identity");
    if (probe->fail_wake)
        workerMessagesEnqueueTestSetFailure(kWorkerMessageEnqueueFailWakeupPost);
    if (probe->timed)
    {
        probe->result = probe->retain ? sendWorkerMessageTimedRetainOnRefusal(
                                            0, foreignMessageCallback, foreignMessageCleanup, 60000, probe, NULL, NULL)
                                      : sendWorkerMessageTimedWithCleanup(
                                            0, foreignMessageCallback, foreignMessageCleanup, 60000, probe, NULL, NULL);
    }
    else
    {
        probe->result = probe->retain ? sendWorkerMessageForceQueueRetainOnRefusal(
                                            0, foreignMessageCallback, foreignMessageCleanup, probe, NULL, NULL)
                                      : sendWorkerMessageForceQueueWithCleanup(
                                            0, foreignMessageCallback, foreignMessageCleanup, probe, NULL, NULL);
    }
    return 0;
}

// Worker 0 stays on this thread. Join the poster before inspecting its result or running the loop.
static void postFromForeignThread(foreign_message_probe_t *probe)
{
    wthread_t poster;
    require(threadCreate(&poster, foreignMessagePoster, probe) == kWThreadErrorNone, "failed to create foreign poster");
    require(threadJoin(poster) == 0, "failed to join foreign poster");
}

static void testCheckpointClosesMessageAdmission(void)
{
    worker_t *worker = getWorker(0);
    require(workerInstallApplicationQuiesceRequest(worker, testShutdownContext()) != kWorkerQuiesceRequestUnavailable,
            "checkpoint fixture could not publish its worker quiesce request");
    require(atomicLoadRelaxed(&worker->message_admission_open),
            "publishing the request closed message admission before the owner checkpoint");
    require(! wloopIsQuiescing(worker->loop), "publishing the request changed the owner phase");

    // Stop at the checkpoint itself, before workerPerformQuiesce closes resources.
    // The empty worker queue forces any incorrectly admitted post to arm a wake.
    discard wloopProcessEvents(worker->loop, 0);
    require(wloopIsQuiescing(worker->loop), "checkpoint did not close the owner phase");
    require(workerGetLifecycle(worker) == kWorkerLifecycleQuiesceRequested,
            "checkpoint fixture advanced past the message-admission boundary");

    foreign_message_probe_t probes[] = {
        {.timed = false, .retain = false},
        {.timed = false, .retain = true},
        {.timed = true, .retain = false},
        {.timed = true, .retain = true},
    };
    for (size_t i = 0; i < ARRAY_SIZE(probes); ++i)
    {
        foreign_message_probe_t *probe = &probes[i];
        postFromForeignThread(probe);
        require(probe->callbacks == 0, "a message ran after the owner checkpoint");
        require(probe->result == (probe->retain ? kWorkerMessageSubmitRejectedCallerRetains
                                                : kWorkerMessageSubmitRejectedCleanupRan),
                "checkpoint refusal reported the wrong ownership result");
        require(probe->cleanups == (probe->retain ? 0U : 1U),
                "checkpoint refusal violated exactly-once ownership settlement");
        if (! probe->retain)
            require(probe->reason == kWorkerMessageCancelAdmissionClosed,
                    "effective quiescence was misreported as a hard enqueue failure");
    }
    require(! atomicLoadRelaxed(&worker->message_admission_open),
            "normal phase closed while the worker-message gate remained open");
}

void testCheckpointClosesMessageAdmissionInIsolatedProcess(void)
{
    pid_t pid = fork();
    require(pid >= 0, "fork failed for checkpoint message-admission case");
    if (pid == 0)
    {
        initTestGlobalState();
        testCheckpointClosesMessageAdmission();
        shutdownTestGlobalState();
        _Exit(0);
    }

    int status = 0;
    require(waitpid(pid, &status, 0) == pid, "waitpid failed for checkpoint message-admission case");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "checkpoint message-admission child failed");
}

typedef struct local_batch_cleanup_probe_s
{
    worker_t    *worker;
    unsigned int stopper_runs;
    unsigned int final_batch_runs;
    unsigned int pending_cleanups;
    unsigned int nested_runs;
    unsigned int nested_cleanups;
    bool         cleanup_saw_normal_authority;
} local_batch_cleanup_probe_t;

static void localBatchNestedCallback(void *worker, void *arg1, void *arg2, void *arg3)
{
    local_batch_cleanup_probe_t *probe = arg1;
    discard                      worker;
    discard                      arg2;
    discard                      arg3;
    ++probe->nested_runs;
}

static void localBatchNestedCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    local_batch_cleanup_probe_t *probe = arg1;
    discard                      arg2;
    discard                      arg3;
    require(reason == kWorkerMessageCancelAdmissionClosed,
            "pending cleanup re-entry used the wrong cancellation reason");
    ++probe->nested_cleanups;
}

static void localBatchFinalCallback(void *worker, void *arg1, void *arg2, void *arg3)
{
    local_batch_cleanup_probe_t *probe = arg1;
    discard                      worker;
    discard                      arg2;
    discard                      arg3;
    ++probe->final_batch_runs;
}

static void localBatchPendingCallback(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard worker;
    discard arg1;
    discard arg2;
    discard arg3;
    require(false, "work queued during the final turn ran past the next stop checkpoint");
}

static void localBatchPendingCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    local_batch_cleanup_probe_t *probe = arg1;
    discard                      arg2;
    discard                      arg3;

    require(reason == kWorkerMessageCancelQuiesced, "pending final-turn work used the wrong cancellation reason");
    ++probe->pending_cleanups;
    probe->cleanup_saw_normal_authority |= wloopCurrentThreadInNormalCallback(probe->worker->loop);
    sendWorkerMessageWithCleanup(
        probe->worker->wid, localBatchNestedCallback, localBatchNestedCleanup, probe, NULL, NULL);
}

static void localBatchStopper(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                    *worker = worker_arg;
    local_batch_cleanup_probe_t *probe  = arg1;
    discard                      arg2;
    discard                      arg3;

    ++probe->stopper_runs;
    require(workerInstallApplicationQuiesceRequest(worker, testShutdownContext()) != kWorkerQuiesceRequestUnavailable,
            "final-batch stopper could not request worker quiescence");
    require(! wloopIsQuiescing(worker->loop), "stop request closed the currently admitted turn");
    require(sendWorkerMessageForceQueueWithCleanup(
                worker->wid, localBatchPendingCallback, localBatchPendingCleanup, probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "final turn refused a queued submission after requesting stop");
    require(sendWorkerMessageTimedWithCleanup(
                worker->wid, localBatchPendingCallback, localBatchPendingCleanup, 60000U, probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "final turn refused a timed submission after requesting stop");
}

static void testFinalBatchAndPendingCleanup(void)
{
    local_batch_cleanup_probe_t probe = {.worker = getWorker(0)};

    require(sendWorkerMessageForceQueueWithCleanup(0, localBatchStopper, NULL, &probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue the final-batch stopper");
    require(sendWorkerMessageForceQueueWithCleanup(0, localBatchFinalCallback, NULL, &probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to queue the final-batch continuation");
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    /* Force the final-turn backlog onto the deferred retry path. Quiescence
     * must cancel the retry before freeing its embedded queue record. */
    atomicStoreExplicit(&g_fail_wakeup_post, true, memory_order_release);
#endif
    discard wloopProcessEvents(probe.worker->loop, 0);
    require(probe.stopper_runs == 1 && probe.final_batch_runs == 1,
            "stop request interrupted callbacks in the admitted worker-message batch");
    require(probe.pending_cleanups == 0, "pending work was canceled before the turn finished");

    discard wloopProcessEvents(probe.worker->loop, 0);
    require(wloopIsQuiescing(probe.worker->loop), "the next owner checkpoint did not enter quiescence");
    workerPerformQuiesce(probe.worker, testShutdownContext());
#ifdef WW_WORKER_MESSAGE_LINK_WRAP
    atomicStoreExplicit(&g_fail_wakeup_post, false, memory_order_release);
#endif
    require(probe.pending_cleanups == 2, "queued and timed final-turn work did not each cancel exactly once");
    require(! probe.cleanup_saw_normal_authority, "pending cancellation inherited normal callback authority");
    require(probe.nested_runs == 0 && probe.nested_cleanups == 2,
            "cancellation re-entry was not refused and settled after the effective closure");
}

void testFinalBatchAndPendingCleanupInIsolatedProcess(void)
{
    pid_t pid = fork();
    require(pid >= 0, "fork failed for final-batch cancellation case");
    if (pid == 0)
    {
        initTestGlobalState();
        testFinalBatchAndPendingCleanup();
        shutdownTestGlobalState();
        _Exit(0);
    }

    int status = 0;
    require(waitpid(pid, &status, 0) == pid, "waitpid failed for final-batch cancellation case");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "final-batch cancellation child failed");
}

enum
{
    kLocalBatchPositionRecords = 16,
};

typedef struct local_batch_position_probe_s
{
    worker_t    *worker;
    uint32_t     stopper_position;
    unsigned int started;
    unsigned int cleanups;
} local_batch_position_probe_t;

static void localBatchPositionCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                     *worker   = worker_arg;
    local_batch_position_probe_t *probe    = arg1;
    const uint32_t                position = (uint32_t) (uintptr_t) arg2;
    discard                       arg3;

    require(worker == probe->worker, "local-batch position callback ran on the wrong worker");
    ++probe->started;
    if (position == probe->stopper_position)
    {
        require(wloopRequestQuiesce(worker->loop), "local-batch position stopper could not request quiescence");
    }
}

static void localBatchPositionCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    local_batch_position_probe_t *probe = arg1;
    discard                       arg2;
    discard                       arg3;

    require(reason == kWorkerMessageCancelQuiesced, "local-batch position cleanup used the wrong reason");
    ++probe->cleanups;
}

static void testLocalBatchQuiescencePosition(uint32_t stopper_position)
{
    local_batch_position_probe_t probe = {
        .worker           = getWorker(0),
        .stopper_position = stopper_position,
    };
    require(stopper_position < kLocalBatchPositionRecords, "invalid local-batch stopper position");

    for (uint32_t position = 0; position < kLocalBatchPositionRecords; ++position)
    {
        require(sendWorkerMessageForceQueueWithCleanup(0,
                                                       localBatchPositionCallback,
                                                       localBatchPositionCleanup,
                                                       &probe,
                                                       (void *) (uintptr_t) position,
                                                       NULL) == kWorkerMessageSubmitAccepted,
                "failed to queue a local-batch position record");
    }
    discard wloopProcessEvents(probe.worker->loop, 0);

    require(probe.started == kLocalBatchPositionRecords,
            "stop request interrupted the admitted batch at its configured request position");
    require(probe.cleanups == 0, "completed final-batch records also ran cancellation cleanup");
    discard wloopProcessEvents(probe.worker->loop, 0);
    require(wloopIsQuiescing(probe.worker->loop), "next checkpoint did not observe the final-batch stop request");
}

void testLocalBatchQuiescencePositionsInIsolatedProcess(void)
{
    const uint32_t positions[] = {0, kLocalBatchPositionRecords / 2U, kLocalBatchPositionRecords - 1U};
    for (uint32_t index = 0; index < ARRAY_SIZE(positions); ++index)
    {
        pid_t pid = fork();
        require(pid >= 0, "fork failed for local-batch position case");
        if (pid == 0)
        {
            initTestGlobalState();
            testLocalBatchQuiescencePosition(positions[index]);
            shutdownTestGlobalState();
            _Exit(0);
        }

        int status = 0;
        require(waitpid(pid, &status, 0) == pid, "waitpid failed for local-batch position case");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "local-batch position child failed");
    }
}

typedef enum pending_cleanup_kind_e
{
    kPendingCleanupQueued,
    kPendingCleanupTimed,
} pending_cleanup_kind_e;

typedef struct pending_cleanup_reentry_probe_s
{
    worker_t    *worker;
    uint32_t     timers_before;
    unsigned int primary_cleanups;
    unsigned int nested_callbacks;
    unsigned int nested_cleanups;
    bool         cleanup_saw_normal_authority;
} pending_cleanup_reentry_probe_t;

static void pendingCleanupNestedCallback(void *worker, void *arg1, void *arg2, void *arg3)
{
    pending_cleanup_reentry_probe_t *probe = arg1;
    discard                          worker;
    discard                          arg2;
    discard                          arg3;
    ++probe->nested_callbacks;
}

static void pendingCleanupNestedCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    pending_cleanup_reentry_probe_t *probe = arg1;
    discard                          arg2;
    discard                          arg3;

    require(reason == kWorkerMessageCancelAdmissionClosed,
            "pending cleanup re-entry used the wrong immediate-refusal reason");
    ++probe->nested_cleanups;
}

static void pendingCleanupUnexpectedCallback(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard worker;
    discard arg1;
    discard arg2;
    discard arg3;
    require(false, "pending worker-message cleanup fixture unexpectedly ran a callback");
}

static void pendingCleanupReentry(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    pending_cleanup_reentry_probe_t *probe = arg1;
    discard                          arg2;
    discard                          arg3;

    require(reason == kWorkerMessageCancelQuiesced, "pending cleanup fixture used the wrong cancellation reason");
    require(wloopNTimers(probe->worker->loop) == probe->timers_before,
            "pending cleanup ran before its timer was disarmed");
    ++probe->primary_cleanups;
    probe->cleanup_saw_normal_authority = wloopCurrentThreadInNormalCallback(probe->worker->loop);
    sendWorkerMessageWithCleanup(
        probe->worker->wid, pendingCleanupNestedCallback, pendingCleanupNestedCleanup, probe, NULL, NULL);
}

static void testPendingCleanupReentry(pending_cleanup_kind_e kind)
{
    pending_cleanup_reentry_probe_t probe = {
        .worker        = getWorker(0),
        .timers_before = wloopNTimers(getWorkerLoop(0)),
    };
    const worker_message_submit_result_e result =
        kind == kPendingCleanupTimed
            ? sendWorkerMessageTimedWithCleanup(
                  0, pendingCleanupUnexpectedCallback, pendingCleanupReentry, 60000, &probe, NULL, NULL)
            : sendWorkerMessageForceQueueWithCleanup(
                  0, pendingCleanupUnexpectedCallback, pendingCleanupReentry, &probe, NULL, NULL);
    require(result == kWorkerMessageSubmitAccepted, "pending cleanup fixture was not accepted");
    require(wloopNTimers(probe.worker->loop) == probe.timers_before + (kind == kPendingCleanupTimed),
            "pending cleanup fixture has the wrong number of timers");

    workerMessagesCloseAdmission(probe.worker);
    workerMessagesCleanupPending(probe.worker);
    require(probe.primary_cleanups == 1, "pending cleanup did not run exactly once");
    require(! probe.cleanup_saw_normal_authority, "pending cleanup inherited normal callback authority");
    require(probe.nested_callbacks == 0, "pending cleanup re-entry unexpectedly executed inline");
    require(probe.nested_cleanups == 1, "pending cleanup re-entry did not settle exactly once");
}

void testPendingCleanupReentryInIsolatedProcess(void)
{
    const pending_cleanup_kind_e kinds[] = {kPendingCleanupQueued, kPendingCleanupTimed};
    for (uint32_t index = 0; index < ARRAY_SIZE(kinds); ++index)
    {
        pid_t pid = fork();
        require(pid >= 0, "fork failed for pending-cleanup re-entry case");
        if (pid == 0)
        {
            initTestGlobalState();
            testPendingCleanupReentry(kinds[index]);
            shutdownTestGlobalState();
            _Exit(0);
        }

        int status = 0;
        require(waitpid(pid, &status, 0) == pid, "waitpid failed for pending-cleanup re-entry case");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "pending-cleanup re-entry child failed");
    }
}

static void testForeignDelayedCancellation(bool arm_timer_first)
{
    worker_t      *worker         = getWorker(0);
    wloop_t       *loop           = worker->loop;
    const uint32_t timers_before  = wloopNTimers(loop);
    const size_t   records_before = masterpoolGetCheckedOut(GSTATE.masterpool_messages);

    // Both refusals release the private record. Only the cleanup form takes the payload.
    foreign_message_probe_t retained = {.timed = true, .retain = true, .fail_wake = true};
    postFromForeignThread(&retained);
    require(retained.result == kWorkerMessageSubmitRejectedCallerRetains && ! retained.callbacks && ! retained.cleanups,
            "refused delayed setup took caller ownership");
    foreign_message_probe_t refused = {.timed = true, .fail_wake = true};
    postFromForeignThread(&refused);
    require(refused.result == kWorkerMessageSubmitRejectedCleanupRan && ! refused.callbacks && refused.cleanups == 1 &&
                refused.reason == kWorkerMessageCancelEnqueueFailure,
            "refused delayed setup did not report and settle the failed first wake");
    require(masterpoolGetCheckedOut(GSTATE.masterpool_messages) == records_before,
            "refused delayed setup retained its message record");

    // Once accepted, both policies owe one cancellation, even before the owner arms the timer.
    foreign_message_probe_t accepted[] = {{.timed = true}, {.timed = true, .retain = true}};
    for (size_t i = 0; i < ARRAY_SIZE(accepted); ++i)
    {
        postFromForeignThread(&accepted[i]);
        require(accepted[i].result == kWorkerMessageSubmitAccepted && ! accepted[i].callbacks && ! accepted[i].cleanups,
                "foreign delayed setup did not transfer ownership to the queue");
    }
    require(wloopNTimers(loop) == timers_before, "foreign poster installed a timer before owner dispatch");
    if (arm_timer_first)
    {
        require(wloopProcessEvents(loop, 0) >= 0 && wloopNTimers(loop) == timers_before + ARRAY_SIZE(accepted),
                "owner did not arm both accepted timers");
    }

    workerMessagesCloseAdmission(worker);
    workerMessagesCleanupPending(worker);
    require(! retained.callbacks && ! retained.cleanups && ! refused.callbacks && refused.cleanups == 1,
            "refused delayed setup survived in the queue");
    for (size_t i = 0; i < ARRAY_SIZE(accepted); ++i)
    {
        const foreign_message_probe_t *probe = &accepted[i];
        require(probe->callbacks == 0 && probe->cleanups == 1 && probe->reason == kWorkerMessageCancelQuiesced,
                "foreign delayed message did not cancel exactly once at quiescence");
    }
    require(wloopNTimers(loop) == timers_before, "foreign delayed cancellation left an armed timer");
    require(masterpoolGetCheckedOut(GSTATE.masterpool_messages) == records_before,
            "foreign delayed cancellation retained a message record");
}

void testForeignDelayedCancellationInIsolatedProcess(void)
{
    for (uint32_t arm_timer_first = 0; arm_timer_first < 2; ++arm_timer_first)
    {
        pid_t pid = fork();
        require(pid >= 0, "fork failed for foreign delayed cancellation case");
        if (pid == 0)
        {
            initTestGlobalState();
            testForeignDelayedCancellation(arm_timer_first != 0);
            shutdownTestGlobalState();
            _Exit(0);
        }

        int status = 0;
        require(waitpid(pid, &status, 0) == pid, "waitpid failed for foreign delayed cancellation case");
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "foreign delayed cancellation child failed");
    }
}

typedef struct delayed_pattern_probe_s
{
    atomic_int callbacks;
    atomic_int cleanups;
    atomic_int quiesced_cleanups;
} delayed_pattern_probe_t;

static void delayedPatternCallback(void *worker_arg, void *arg1, void *arg2, void *arg3)
{
    worker_t                *worker = worker_arg;
    delayed_pattern_probe_t *probe  = arg1;
    discard                  arg2;
    discard                  arg3;

    require(worker->wid == 0, "delayed pattern callback ran on the wrong worker");
    atomicAddExplicit(&probe->callbacks, 1, memory_order_relaxed);
}

static void delayedPatternCleanup(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    delayed_pattern_probe_t *probe = arg1;
    discard                  arg2;
    discard                  arg3;

    if (reason == kWorkerMessageCancelQuiesced)
    {
        atomicAddExplicit(&probe->quiesced_cleanups, 1, memory_order_relaxed);
    }
    atomicAddExplicit(&probe->cleanups, 1, memory_order_relaxed);
}

static void waitForDelayedPatternCallbacks(wloop_t *loop, const delayed_pattern_probe_t *probe, int expected,
                                           const char *message)
{
    for (uint32_t attempt = 0; attempt < 5000U && atomicLoadRelaxed(&probe->callbacks) < expected; ++attempt)
    {
        wwSleepMS(1);
        discard wloopProcessEvents(loop, 0);
    }
    require(atomicLoadRelaxed(&probe->callbacks) == expected, message);
}

static uint32_t delayedPatternDeadline(uint32_t index)
{
    switch (index % 4U)
    {
    case 0:
        return 5; /* equal deadlines */
    case 1:
        return index / 4U % 16U + 1U; /* increasing */
    case 2:
        return 16U - (index / 4U % 16U); /* decreasing */
    default:
        return (index * 7U) % 16U + 1U; /* mixed */
    }
}

static void testDelayedPatternCompletionAndCancellation(void)
{
    enum
    {
        kPatternRecords = 256,
        kMixedImmediate = 128,
        kMixedDelayed   = 128,
    };
    delayed_pattern_probe_t probe;
    memoryZero(&probe, sizeof(probe));
    atomic_init(&probe.callbacks, 0);
    atomic_init(&probe.cleanups, 0);
    atomic_init(&probe.quiesced_cleanups, 0);
    wloop_t *loop = getWorkerLoop(0);

    for (uint32_t index = 0; index < kPatternRecords; ++index)
    {
        require(
            sendWorkerMessageTimedWithCleanup(
                0, delayedPatternCallback, delayedPatternCleanup, delayedPatternDeadline(index), &probe, NULL, NULL) ==
                kWorkerMessageSubmitAccepted,
            "failed to arm a delayed pattern record");
    }
    waitForDelayedPatternCallbacks(
        loop, &probe, kPatternRecords, "delayed equal/increasing/decreasing/mixed records did not all complete");
    require(atomicLoadRelaxed(&probe.cleanups) == 0, "completed delayed pattern record unexpectedly ran cleanup");

    for (uint32_t index = 0; index < kMixedImmediate + kMixedDelayed; ++index)
    {
        const uint32_t delay_ms = index < kMixedImmediate ? 1U : 60000U;
        require(sendWorkerMessageTimedWithCleanup(
                    0, delayedPatternCallback, delayedPatternCleanup, delay_ms, &probe, NULL, NULL) ==
                    kWorkerMessageSubmitAccepted,
                "failed to arm a mixed completion/cancellation record");
    }
    waitForDelayedPatternCallbacks(loop,
                                   &probe,
                                   kPatternRecords + kMixedImmediate,
                                   "mixed immediate delayed records did not complete before quiescence");

    workerMessagesCloseAdmission(getWorker(0));
    workerMessagesCleanupPending(getWorker(0));
    require(atomicLoadRelaxed(&probe.callbacks) == kPatternRecords + kMixedImmediate,
            "mixed delayed cancellation ran an unexpected callback");
    require(atomicLoadRelaxed(&probe.cleanups) == kMixedDelayed,
            "mixed delayed cancellation did not clean every uncompleted record");
    require(atomicLoadRelaxed(&probe.quiesced_cleanups) == kMixedDelayed,
            "mixed delayed cancellation did not report the quiesced reason");
}

void testDelayedPatternCompletionAndCancellationInIsolatedProcess(void)
{
    pid_t pid = fork();
    require(pid >= 0, "fork failed for delayed pattern completion/cancellation case");
    if (pid == 0)
    {
        initTestGlobalState();
        testDelayedPatternCompletionAndCancellation();
        shutdownTestGlobalState();
        _Exit(0);
    }

    int status = 0;
    require(waitpid(pid, &status, 0) == pid, "waitpid failed for delayed pattern completion/cancellation case");
    require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "delayed pattern completion/cancellation child failed");
}
#endif

void testAdmissionOpenIsOneWayAndChecked(void)
{
    worker_t incomplete;
    memoryZero(&incomplete, sizeof(incomplete));
    incomplete.wid = 0;
    mutexInit(&incomplete.control_mutex);
    atomic_init(&incomplete.lifecycle, (w_atomic_int_value_t) kWorkerLifecycleInitialized);
    atomic_init(&incomplete.teardown_started, false);
    atomic_init(&incomplete.message_admission_open, false);

    require(! workerMessagesOpenAdmission(&incomplete), "message admission opened before loop/queue readiness");
    require(! atomicLoadRelaxed(&incomplete.message_admission_open), "failed open changed the admission gate");
    mutexDestroy(&incomplete.control_mutex);

    require(! workerMessagesOpenAdmission(getWorker(0)), "duplicate message-admission open was accepted");
}

void testOwningWorkerOutsideCallbackQueues(void)
{
    probeReset();
    sendWorkerMessageWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL);
    require(probeRuns() == 0, "same-worker message outside a callback executed inline");
    require(probeCleanups() == 0, "queued same-worker message ran cleanup before settlement");
    require(wloopProcessEvents(getWorkerLoop(0), 0) >= 0 && probeRuns() == 1 && probeCleanups() == 0,
            "queued same-worker message did not run exactly once");
}

void testOtherWorkerQueues(void)
{
    probeReset();
    sendWorkerMessageWithCleanup(1, probeCallback, probeCleanup, NULL, NULL, NULL);
    require(probeRuns() == 0, "message aimed at worker 1 executed inline on worker 0");
    require(probeCleanups() == 0, "queued message ran its cleanup callback");
}

static WTHREAD_ROUTINE(unregisteredPosterRoutine)
{
    discard userdata;

    require(getWID() == kInvalidWID, "poster thread was not unregistered");

    // Same target as the inline case above: an unregistered caller must never
    // take the inline branch, even for worker 0.
    sendWorkerMessageWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL);
    return 0;
}

void testUnregisteredThreadQueues(void)
{
    probeReset();

    wthread_t thread;
    require(threadCreate(&thread, unregisteredPosterRoutine, NULL) == kWThreadErrorNone,
            "failed to spawn unregistered poster thread");
    require(threadJoin(thread) == 0, "failed to join unregistered poster thread");

    require(probeRuns() == 0, "unregistered thread executed a worker message inline");
    require(probeCleanups() == 0, "queued message from an unregistered thread ran its cleanup");
}

void testOutOfRangeCallerQueues(void)
{
    probeReset();

    testWorkerBindWID(getWorkersCount());
    sendWorkerMessageWithCleanup(0, probeCallback, probeCleanup, NULL, NULL, NULL);
    testWorkerBindWID(0);

    require(probeRuns() == 0, "out-of-range identity executed a worker message inline");
    require(probeCleanups() == 0, "message queued from lwIP ran its cleanup");
}

void testInvalidTargetsCleanUpExactlyOnce(void)
{
    const wid_t unregistered_wid = getWorkersCount();

    const wid_t bad_targets[] = {kInvalidWID, unregistered_wid};

    for (size_t i = 0; i < ARRAY_SIZE(bad_targets); ++i)
    {
        probeReset();
        require(! sendWorkerMessageForceQueueWithCleanup(bad_targets[i], probeCallback, probeCleanup, NULL, NULL, NULL),
                "posting to an undeliverable target reported success");
        require(probeRuns() == 0, "undeliverable target still ran the callback");
        require(probeCleanups() == 1, "undeliverable target did not run cleanup exactly once");

        probeReset();
        sendWorkerMessageWithCleanup(bad_targets[i], probeCallback, probeCleanup, NULL, NULL, NULL);
        require(probeRuns() == 0, "undeliverable target still ran the callback");
        require(probeCleanups() == 1, "undeliverable target did not run cleanup exactly once");

        probeReset();
        const bool accepted =
            sendWorkerMessageTimedWithCleanup(bad_targets[i], probeCallback, probeCleanup, 25, NULL, NULL, NULL);
        require(! accepted, "posting a timed message to an undeliverable target reported success");
        require(probeRuns() == 0, "undeliverable timed target still ran the callback");
        require(probeCleanups() == 1, "undeliverable timed target did not run cleanup exactly once");
    }
}
