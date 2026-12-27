#include "pipe_tunnel.h"

/* Cross-worker pipe forwarding with one explicit owner for each pair. */

#include "buffer_queue.h"
#include "close_drain.h"
#include "global_state.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "managers/node_manager.h"
#include "managers/signal_manager.h"
#include "routed_payload.h"
#include "tunnel.h"
#include "tunnel_dispatch.h"
#include "tunnel_stream.h"

typedef struct pipe_pair_s pipe_pair_t;

enum
{
    kPipeReplayEntries    = 64,
    kPipeCachedRouteSlots = 16
};

#ifdef WW_PIPE_TUNNEL_TEST_SEAM
void pipeTunnelAfterFastStopCheckTestSeam(tunnel_t *wrapper, line_t *source_line);
void pipeTunnelDrainStartedTestSeam(close_drain_t *finish);
void pipeTunnelRegisteredTestSeam(tunnel_t *wrapper, line_t *line);
#endif

typedef enum pipe_line_role_e
{
    kPipeLineNone = 0,
    kPipeLineBorrowed,
    kPipeLineOwned,
} pipe_line_role_t;

typedef struct pipetunnel_line_state_s
{
    pipe_pair_t *pair;
    uint8_t      role;
    bool         transport_paused; /* physical prev-side writes before pipeTo() */
} pipetunnel_line_state_t;

typedef struct pipetunnel_state_s
{
    /* Kept first so the wrapper's historical child lookup remains trivial. */
    tunnel_t    *child;
    pipe_pair_t *pairs;
    wmutex_t     pairs_lock;
    atomic_bool  stopping;
    bool         pairs_lock_initialized;
} pipetunnel_state_t;

/* Only parked datagrams need extra storage. The buffer FIFO owns the
 * payload, and its identity selects the route among mixed deliveries. */
typedef struct pipe_route_s
{
    sbuf_t            *payload;
    routing_context_t *route;
} pipe_route_t;

#define i_type           pipe_route_queue_t
#define i_key            pipe_route_t
#define i_opt            c_no_clone
#define i_keydrop(entry) lineDiscardPayloadRoute((entry)->route)
#include "stc/queue.h"

/* BufferQueue charges at least the header and alignment per accepted
 * buffer. Even if every entry has a route, STC's power-of-two ring and
 * spare slot fit its signed allocation size after buffer admission. */
_Static_assert(SIZE_MAX / (sizeof(sbuf_t) + kSbufAllocationAlignment) <= PTRDIFF_MAX / (2 * sizeof(pipe_route_t)),
               "PipeTunnel route ring cannot represent the payload queue");

typedef struct pipe_flow_s
{
    /* Receiver publishes pressure before queuing Pause and clears it after replay. */
    atomic_bool held;
    /* Producer worker only. An early Pause stands in for its queued notification. */
    bool producer_paused;
    bool early_pause;
    /* Receiver worker only. */
    bool                   paused;
    bool                   resume_pending;
    wloop_deferred_t       wake;
    tunnel_feedback_wait_t delivery;
    pipe_route_queue_t     routes;
    buffer_queue_t         pending;
    close_drain_t          finish;
    pipe_pair_t           *pair;
} pipe_flow_t;

struct pipe_pair_s
{
    pipe_flow_t              up;   /* borrowed producer -> owned receiver */
    pipe_flow_t              down; /* owned producer -> borrowed receiver */
    pipe_pair_t             *prev;
    pipe_pair_t             *next;
    tunnel_t                *wrapper;
    line_t                  *borrowed_line;
    line_t                  *owned_line;
    PipeReleaseReservationFn release; // destination worker after publication
    atomic_u32_t             refs;
    atomic_bool              borrowed_attached;
    atomic_bool              owned_attached;
    atomic_bool              registered;
    atomic_bool              terminal;
    atomic_bool              prev_finished;
    atomic_bool              next_finished;
};

typedef enum pipe_message_type_e
{
    kPipeMessageInit,
    kPipeMessageInitPaused,
    kPipeMessageEst,
    kPipeMessageFinish,
    kPipeMessageAbort,
    kPipeMessagePayload,
    kPipeMessagePause,
    kPipeMessageResume,
} pipe_message_type_t;

typedef enum pipe_send_result_e
{
    kPipeSendAdmitted,
    kPipeSendAlreadyTerminal,
    kPipeSendRefused,
} pipe_send_result_t;

static void               pipeReconcileLine(pipe_pair_t *pair, line_t *line);
static pipe_send_result_t pipeSend(pipe_flow_t *flow, pipe_message_type_t type, sbuf_t *payload);
static void               pipeReplay(void *userdata);
static void               pipeEscalateRefusal(void);
static void               pipeNotifyPressure(pipe_flow_t *flow, bool paused);

static line_t *pipeReceiver(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    return flow == &pair->up ? pair->owned_line : pair->borrowed_line;
}

static pipe_flow_t *pipeOpposite(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    return flow == &pair->up ? &pair->down : &pair->up;
}

static void pipeCancelWake(pipe_flow_t *flow)
{
    tunnelCancelFeedback(&flow->delivery);
    if (wloopDeferPending(&flow->wake))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &flow->wake);
}

static pipetunnel_state_t *pipeTunnelState(tunnel_t *t)
{
    return tunnelGetState(t);
}

static tunnel_t *getParentTunnel(tunnel_t *t)
{
    return t->prev;
}

/* Each admitted message owns one pair reference. The pair keeps both
 * physical line references through the last delivery or cancellation. */
static void pipePairRef(pipe_pair_t *pair)
{
    const uint32_t previous = atomicIncU32Relaxed(&pair->refs);
    assert(previous != 0 && previous < UINT32_MAX);
    if (UNLIKELY(previous == 0 || previous == UINT32_MAX))
    {
        LOGF("PipeTunnel: pair reference count is dead or overflowed (%u)", (unsigned int) previous);
        abortProgramNow(1);
    }
}

static void pipePairUnref(pipe_pair_t *pair)
{
    const uint32_t previous = atomicDecU32Explicit(&pair->refs, memory_order_acq_rel);
    assert(previous != 0);
    if (UNLIKELY(previous == 0))
    {
        LOGF("PipeTunnel: pair reference count underflow");
        abortProgramNow(1);
    }
    if (previous != 1)
    {
        return;
    }

    const bool registered        = atomicLoadExplicit(&pair->registered, memory_order_relaxed);
    const bool borrowed_attached = atomicLoadExplicit(&pair->borrowed_attached, memory_order_relaxed);
    const bool owned_attached    = atomicLoadExplicit(&pair->owned_attached, memory_order_relaxed);
    assert(! registered && ! borrowed_attached && ! owned_attached);
    if (UNLIKELY(registered || borrowed_attached || owned_attached))
    {
        LOGF("PipeTunnel: final pair release occurred while still registered or attached");
        abortProgramNow(1);
    }

    /* The pair, rather than either attached side, owns these physical
     * references. Keeping them through the last queued message prevents a
     * sender from racing a detach and incrementing a line that has already
     * returned to the pool. */
    lineUnref(pair->borrowed_line);
    lineUnref(pair->owned_line);
    memoryFree(pair);
}

static void pipePairMaybeUnregister(pipe_pair_t *pair)
{
    pipetunnel_state_t *state                      = pipeTunnelState(pair->wrapper);
    bool                release_registry_reference = false;

    /* Both sides may detach concurrently. Recheck them while serialized so
     * the classic two stores/two stale loads race cannot strand a registry-only
     * pair after each detacher observed the other side as still attached. */
    mutexLock(&state->pairs_lock);
    if (atomicLoadExplicit(&pair->registered, memory_order_acquire) &&
        ! atomicLoadExplicit(&pair->borrowed_attached, memory_order_acquire) &&
        ! atomicLoadExplicit(&pair->owned_attached, memory_order_acquire))
    {
        atomicStoreExplicit(&pair->registered, false, memory_order_release);
        if (pair->prev != NULL)
        {
            pair->prev->next = pair->next;
        }
        else
        {
            assert(state->pairs == pair);
            if (UNLIKELY(state->pairs != pair))
            {
                LOGF("PipeTunnel: pair registry head mismatch during unregister");
                abortProgramNow(1);
            }
            state->pairs = pair->next;
        }
        if (pair->next != NULL)
        {
            pair->next->prev = pair->prev;
        }
        pair->prev                 = NULL;
        pair->next                 = NULL;
        release_registry_reference = true;
    }
    mutexUnlock(&state->pairs_lock);

    if (release_registry_reference)
    {
        /* Registry ownership. */
        pipePairUnref(pair);
    }
}

static void releaseReservation(pipe_pair_t *pair)
{
    PipeReleaseReservationFn release = pair->release;
    pair->release                    = NULL;
    if (release)
    {
        assert(lineIsOnCurrentWorker(pair->owned_line));
        release(pipeTunnelState(pair->wrapper)->child, lineGetWID(pair->owned_line));
    }
}

/* Callers hold an attached side on its worker, or are rolling back an owned
 * side before any Init could reach its worker. */
static void pipePairDetach(pipe_pair_t *pair, line_t *line)
{
    atomic_bool *attached;

    if (line == pair->borrowed_line)
    {
        attached = &pair->borrowed_attached;
    }
    else
    {
        assert(line == pair->owned_line);
        if (UNLIKELY(line != pair->owned_line))
        {
            LOGF("PipeTunnel: detach received an unrelated line");
            abortProgramNow(1);
        }
        attached = &pair->owned_attached;
    }

    /* Return an unclaimed reservation before publishing detach. Once both
     * sides detach, the peer can remove this pair from the registry. A
     * refused initial post never transferred the caller's reservation. */
    if (line == pair->owned_line && atomicLoadExplicit(&pair->registered, memory_order_acquire))
        releaseReservation(pair);
    const bool was_attached = atomicExchangeExplicit(attached, false, memory_order_acq_rel);
    assert(was_attached);
    discard was_attached;

    pipe_flow_t *incoming = line == pair->owned_line ? &pair->up : &pair->down;
    // A reply already in flight must not recreate this reader's Pause.
    atomicStoreRelaxed(&incoming->held, false);
    pipeCancelWake(incoming);
    closeDrainEnd(&incoming->finish);
    pipe_route_queue_t_drop(&incoming->routes);
    bufferqueueDestroy(&incoming->pending);
    pipetunnel_line_state_t *ls = lineGetState(line, pair->wrapper);
    assert(ls->pair == pair);
    lineZeroState(ls, sizeof(*ls));

    /* This attached side's pair reference. The pair-held line references are
     * released together only after both sides and all messages detach. */
    pipePairMaybeUnregister(pair);
    pipePairUnref(pair);
}

static void pipeCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    pipetunnel_line_state_t *ls   = lineGetState(line, t);
    pipe_pair_t             *pair = ls->pair;
    if (pair == NULL)
    {
        lineZeroState(ls, sizeof(*ls));
        return;
    }
    // A fatal refusal has no Finish callback. Wake the other owner even
    // when it is asleep on a gate, and suppress older posted work there.
    if (reason == kLineCleanupAbort && ! atomicExchangeExplicit(&pair->terminal, true, memory_order_acq_rel))
    {
        const bool borrowed = line == pair->borrowed_line;
        if (atomicLoadExplicit(borrowed ? &pair->owned_attached : &pair->borrowed_attached, memory_order_acquire) &&
            pipeSend(borrowed ? &pair->up : &pair->down, kPipeMessageAbort, NULL) == kPipeSendRefused)
            pipeEscalateRefusal();
    }
    pipePairDetach(pair, line);
}

/* The destination worker is the only one that registers or closes a
 * published companion. Stop also visits a canceled first post, before
 * there has been a chance to register or submit the child's Init. */
static void pipeEnsureCreator(pipe_pair_t *pair, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    if (line == pair->owned_line && line->creator == NULL)
    {
        lineRegisterCreator(line, pair->wrapper);
#ifdef WW_PIPE_TUNNEL_TEST_SEAM
        pipeTunnelRegisteredTestSeam(pair->wrapper, line);
#endif
    }
}

static void pipeReconcileLine(pipe_pair_t *pair, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    const bool borrowed = line == pair->borrowed_line;
    if (! atomicLoadExplicit(borrowed ? &pair->borrowed_attached : &pair->owned_attached, memory_order_acquire))
        return;

    pipeEnsureCreator(pair, line);
    if (atomicLoadExplicit(&pair->terminal, memory_order_acquire))
        tunnelFailLine(pair->wrapper, line);
    else
        tunnelCloseFrom(pair->wrapper, line);
}

static void pipeEscalateRefusal(void)
{
    /* The pair registry is already a complete local terminal owner. Escalation
     * guarantees its no-message Stop fallback will run if the target worker
     * never observes another callback. */
    /* Pair reconciliation remains mandatory after a successful shutdown
     * request, but a queue refusal caused by that accepted shutdown must not
     * race it and replace status zero with an operational failure. */
    if (! signalmanagerRequestShutdownPreservingAcceptedStatus(1))
    {
        LOGF("PipeTunnel: required owner message was refused; orderly shutdown unavailable");
        abortProgramNow(1);
    }
}

static void pipeDiscardPayload(sbuf_t *payload)
{
    if (payload != NULL)
    {
        /* The buffer originated on the opposite worker. Destruction is
         * provenance-safe from either immediate or late cleanup context. */
        sbufDestroy(payload);
    }
}

static void cleanupQueuedPipeMessage(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard      reason;
    pipe_flow_t *flow    = arg1;
    pipe_pair_t *pair    = flow->pair;
    sbuf_t      *payload = arg3;

    /* Leave remaining attachments for worker Stop. Cancellation can run
     * on the destination worker before the sender's close returns. */
    atomicStoreExplicit(&pair->terminal, true, memory_order_release);
    lineDiscardPayloadRoute(arg2);
    pipeDiscardPayload(payload);
    pipePairUnref(pair);
}

static bool pipeMessageLineIsUsable(pipe_pair_t *pair, line_t *line_to)
{
    const bool borrowed = line_to == pair->borrowed_line;
    const bool attached =
        atomicLoadExplicit(borrowed ? &pair->borrowed_attached : &pair->owned_attached, memory_order_acquire);
    const bool usable   = lineCanStartWork(line_to, pair->wrapper);
    const bool terminal = atomicLoadExplicit(&pair->terminal, memory_order_acquire);

    if (usable && attached && ! terminal)
    {
        /* Dispatch runs on the receiving worker. A slot can only be cleared
         * or reused after that side's attachment has been cleared. */
        assert(((pipetunnel_line_state_t *) lineGetState(line_to, pair->wrapper))->pair == pair);
        return true;
    }

    /* Abort or local close can seal admission before cleanup runs. Keep
     * the attachment for its terminal notification. */
    if (attached && ! terminal)
        return false;

    // A message queued before this exact side sent Finish cannot be delivered
    // there. Its surviving peer still has ordered payload and Finish to dispatch.
    const bool retired_normally =
        ! attached && atomicLoadExplicit(borrowed ? &pair->prev_finished : &pair->next_finished, memory_order_acquire);
    if (terminal || ! retired_normally)
    {
        atomicStoreExplicit(&pair->terminal, true, memory_order_release);
        pipeReconcileLine(pair, line_to);
    }
    return false;
}

/* On the producer worker keep queued pressure notifications ordered, but never
 * let an older Resume clear newer pressure already visible from the receiver. */
static bool pipeApplyPressure(pipe_flow_t *flow, bool paused)
{
    if (paused)
    {
        const bool notify     = ! flow->early_pause;
        flow->early_pause     = false;
        flow->producer_paused = true;
        return notify;
    }
    if (atomicLoadRelaxed(&flow->held))
    {
        flow->early_pause = flow->producer_paused;
        return false;
    }
    flow->early_pause     = false;
    flow->producer_paused = false;
    return true;
}

static void pipeRelayPressure(pipe_flow_t *flow, bool paused)
{
    if (! pipeApplyPressure(pipeOpposite(flow), paused))
        return;
    pipe_pair_t *pair = flow->pair;
    if (flow == &pair->up)
        (paused ? tunnelNextUpstreamPause : tunnelNextUpstreamResume)(pair->wrapper, pair->owned_line);
    else
        (paused ? tunnelPrevDownstreamPause : tunnelPrevDownstreamResume)(pair->wrapper, pair->borrowed_line);
}

static bool pipeTakeEarlyPause(pipe_flow_t *flow)
{
    if (flow->producer_paused || ! atomicLoadRelaxed(&flow->held))
        return false;
    flow->producer_paused = true;
    flow->early_pause     = true;
    return true;
}

static void pipeDeliverPayload(pipe_flow_t *flow, sbuf_t *payload, routing_context_t *route)
{
    pipe_pair_t *pair = flow->pair;
    lineDeliverRoutedPayload(pipeReceiver(flow),
                             flow == &pair->up ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload,
                             pair->wrapper,
                             payload,
                             route);
}

static bool pipeDeliveryPending(pipe_flow_t *flow)
{
    return tunnelPayloadPending(pipeReceiver(flow), flow == &flow->pair->up);
}

static bool pipePressurePending(pipe_flow_t *flow)
{
    return tunnelPressurePending(flow->pair->wrapper, pipeReceiver(flow), flow == &flow->pair->up);
}

static void pipeScheduleReplay(void *userdata)
{
    pipe_flow_t *flow = userdata;
    if (wloopDeferPending(&flow->wake))
        return;
    const bool terminal = atomicLoadExplicit(&flow->pair->terminal, memory_order_acquire);
    if (terminal)
        tunnelCancelFeedback(&flow->delivery); // A failed migration must reconcile even a blocked return path.
    else if (tunnelFeedbackPending(&flow->delivery))
        return;
    else if (pipePressurePending(flow))
    {
        // A queued Pause can take over the hold before the next write.
        const bool waiting = tunnelDecide(flow->pair->wrapper,
                                          pipeReceiver(flow),
                                          flow == &flow->pair->up,
                                          kTunnelDecisionPressure,
                                          false,
                                          &flow->delivery,
                                          pipeScheduleReplay,
                                          flow);
        discard    waiting; // Quiescence or a pending forced close owns cleanup on refusal.
        return;
    }
    const bool pending = ! terminal && pipeDeliveryPending(flow);
    if (pending)
    {
        if (! tunnelAfterPayload(
                pipeReceiver(flow), flow == &flow->pair->up, &flow->delivery, pipeScheduleReplay, flow))
            return;
    }
    else if (! wloopDefer(getCurrentWorkerLoop(), &flow->wake, pipeReplay, flow))
    {
        // Closed admission leaves the parked work in the Stop inventory.
        atomicStoreExplicit(&flow->pair->terminal, true, memory_order_release);
        return;
    }

    // Hold the source through an outstanding handoff or a full batch.
    if (! terminal && ! flow->paused && ! flow->resume_pending &&
        (pending || bufferqueueGetEntryCount(&flow->pending) >= kPipeReplayEntries ||
         bufferqueueGetLength(&flow->pending) >= kTunnelPayloadHandoffBytes))
    {
        flow->resume_pending = true;
        pipeNotifyPressure(flow, true);
    }
}

static void pipeReceivePayload(pipe_flow_t *flow, sbuf_t *payload, routing_context_t *route)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(flow);
    // Compact large stream allocations on the receiving worker. A routed
    // datagram always crosses intact with its original snapshot.
    if (! flow->paused && ! flow->resume_pending && ! bufferqueueGetEntryCount(&flow->pending) &&
        tunnelDispatchCanStartBatch(line) && ! pipeDeliveryPending(flow) &&
        (route != NULL ||
         (! tunnelStreamNeedsSplit(payload) && sbufGetQueueCharge(payload) <= 2U * kTunnelPayloadHandoffBytes)))
    {
        pipeDeliverPayload(flow, payload, route);
        if (pipeDeliveryPending(flow))
            pipeScheduleReplay(flow);
        return;
    }

    if (bufferqueueTryPushBack(&flow->pending, &payload))
    {
        if (route != NULL)
        {
            /* Debug admission can replace an ordinary buffer. Match the
             * queued identity when stream pieces precede this datagram. */
            pipe_route_queue_t_push(&flow->routes, (pipe_route_t) {.payload = payload, .route = route});
        }
        if (! flow->paused)
            pipeScheduleReplay(flow);
        return;
    }

    /* No policy budget. A buffer or aggregate outside BufferQueue's representable
     * geometry still fails this pair, including on 32-bit builds. */
    LOGW("PipeTunnel: parked payload queue is unrepresentable; closing connection");
    lineDiscardPayloadRoute(route);
    lineReuseBuffer(line, payload);
    tunnelFailLine(pair->wrapper, line);
}

static void pipeFinishExpired(close_drain_t *finish)
{
    pipe_flow_t *flow = container_of(finish, pipe_flow_t, finish);
    pipe_pair_t *pair = flow->pair;
    LOGW("PipeTunnel: closing with %zu parked bytes after the finish drain deadline",
         bufferqueueGetLength(&flow->pending));
    tunnelFailLine(pair->wrapper, pipeReceiver(flow));
}

static void pipeReceiveFinish(pipe_pair_t *pair, line_t *line, pipe_flow_t *flow)
{
    if (bufferqueueGetEntryCount(&flow->pending) != 0 || pipeDeliveryPending(flow))
    {
        /* The source already detached. Only the still-live receiving side can
         * resume these payloads; keep its ordered Finish behind them. */
        closeDrainBegin(&flow->finish, NULL, pipeFinishExpired);
        if (closeDrainArm(&flow->finish, getWorkerLoop(lineGetWID(line))))
        {
#ifdef WW_PIPE_TUNNEL_TEST_SEAM
            pipeTunnelDrainStartedTestSeam(&flow->finish);
#endif
            if (! flow->paused || bufferqueueGetEntryCount(&flow->pending) == 0)
                pipeScheduleReplay(flow);
            // The detached reader discarded its replies. Its producer may
            // need to read ACKs before this direction can finish draining.
            if (pipeOpposite(flow)->producer_paused)
                pipeRelayPressure(flow, false);
            return;
        }
        tunnelFailLine(pair->wrapper, line);
        return;
    }
    pipeReconcileLine(pair, line);
}

/* The message owns the pair independently of the receiving attachment. */
static void pipeApplyMessage(pipe_flow_t *flow, pipe_message_type_t type, routing_context_t *route, sbuf_t *payload)
{
    pipe_pair_t *pair = flow->pair;
    tunnel_t    *t    = pair->wrapper;
    line_t      *line = pipeReceiver(flow);
    if (type == kPipeMessageInit || type == kPipeMessageInitPaused)
        pipeEnsureCreator(pair, line);
    // A paused receiver can accept a post into its own FIFO without a flow call.
    if (! pipeMessageLineIsUsable(pair, line) || ! tunnelDispatchHasTime(line))
    {
        lineDiscardPayloadRoute(route);
        pipeDiscardPayload(payload);
    }
    else
    {
        switch (type)
        {
        case kPipeMessageInit:
        case kPipeMessageInitPaused:
            tunnelNextUpstreamInit(t, line);
            /* A return write from Init may already have notified this producer. */
            if (type == kPipeMessageInitPaused && pipeMessageLineIsUsable(pair, line))
                pipeRelayPressure(flow, true);
            break;
        case kPipeMessageEst:
            tunnelPrevDownstreamEst(t, line);
            break;
        case kPipeMessageAbort:
            tunnelFailLine(t, line);
            break;
        case kPipeMessageFinish:
            pipeReceiveFinish(pair, line, flow);
            break;
        case kPipeMessagePayload:
            pipeReceivePayload(flow, payload, route);
            break;
        case kPipeMessagePause:
        case kPipeMessageResume:
            pipeRelayPressure(flow, type == kPipeMessagePause);
            break;
        }
    }

    pipePairUnref(pair);
}

#define PIPE_RECEIVER(name, type)                                                                                      \
    static void name(void *worker, void *arg1, void *arg2, void *arg3)                                                 \
    {                                                                                                                  \
        discard worker;                                                                                                \
        pipeApplyMessage(arg1, type, arg2, arg3);                                                                      \
    }

PIPE_RECEIVER(pipeOnInit, kPipeMessageInit)
PIPE_RECEIVER(pipeOnInitPaused, kPipeMessageInitPaused)
PIPE_RECEIVER(pipeOnEst, kPipeMessageEst)
PIPE_RECEIVER(pipeOnFinish, kPipeMessageFinish)
PIPE_RECEIVER(pipeOnAbort, kPipeMessageAbort)
PIPE_RECEIVER(pipeOnPayload, kPipeMessagePayload)
PIPE_RECEIVER(pipeOnPause, kPipeMessagePause)
PIPE_RECEIVER(pipeOnResume, kPipeMessageResume)

#undef PIPE_RECEIVER

static pipe_send_result_t pipeSend(pipe_flow_t *flow, pipe_message_type_t type, sbuf_t *payload)
{
    pipe_pair_t *pair = flow->pair;
    if (type != kPipeMessageAbort && atomicLoadExplicit(&pair->terminal, memory_order_acquire))
    {
        pipeDiscardPayload(payload);
        return kPipeSendAlreadyTerminal;
    }

    static const WorkerMessageCallback callbacks[] = {
        [kPipeMessageEst]     = pipeOnEst,
        [kPipeMessageFinish]  = pipeOnFinish,
        [kPipeMessageAbort]   = pipeOnAbort,
        [kPipeMessagePayload] = pipeOnPayload,
        [kPipeMessagePause]   = pipeOnPause,
        [kPipeMessageResume]  = pipeOnResume,
    };
    /* Init uses a separate publication transaction. A bad kind here
     * must never reach the worker queue with a missing callback. */
    if (UNLIKELY((unsigned) type >= ARRAY_SIZE(callbacks) || callbacks[type] == NULL))
    {
        LOGF("PipeTunnel: message kind %d has no registered callback", (int) type);
        abortProgramNow(1);
    }
    line_t            *line_to = pipeReceiver(flow);
    routing_context_t *route   = payload == NULL ? NULL : lineCapturePayloadRoute(pipeReceiver(pipeOpposite(flow)));
    pipePairRef(pair);
    if (sendWorkerMessageForceQueueWithCleanup(
            lineGetWID(line_to), callbacks[type], cleanupQueuedPipeMessage, flow, route, payload) ==
        kWorkerMessageSubmitAccepted)
        return kPipeSendAdmitted;
    return kPipeSendRefused;
}

static pipe_pair_t *pipeLinePair(tunnel_t *t, line_t *line)
{
    pipetunnel_line_state_t *ls = lineGetState(line, t);
    return ls->pair;
}

static void pipeNotifyPressure(pipe_flow_t *flow, bool paused)
{
    pipe_pair_t *pair = flow->pair;
    atomicStoreRelaxed(&flow->held, paused);
    if (atomicLoadExplicit(flow == &pair->down ? &pair->next_finished : &pair->prev_finished, memory_order_acquire))
        return;
    const pipe_send_result_t result =
        pipeSend(pipeOpposite(flow), paused ? kPipeMessagePause : kPipeMessageResume, NULL);
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, pipeReceiver(flow));
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
}

/* Wait only for this direction's handoff and returning pressure. An
 * unrelated control or reply can still be queued when the pump runs. */
static void pipeReplay(void *userdata)
{
    pipe_flow_t *flow = userdata;
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(flow);
    /* This attachment owns the pair and cancels the wake before unlink.
     * A receiver's reverse Pause or Finish can only run after this turn.
     * A local terminal action below is always followed by return. */
    if (! tunnelDispatchHasTime(line))
        return;

    unsigned remaining = kPipeReplayEntries;
    size_t   bytes     = 0;
    while (pipeMessageLineIsUsable(pair, line))
    {
        if (closeDrainIsActive(&flow->finish) && closeDrainTimeRemaining(&flow->finish) == 0)
        {
            pipeFinishExpired(&flow->finish);
            return;
        }
        if (pipePressurePending(flow) || pipeDeliveryPending(flow))
        {
            pipeScheduleReplay(flow);
            return;
        }
        if (bufferqueueGetEntryCount(&flow->pending) == 0)
        {
            if (closeDrainIsActive(&flow->finish))
                pipeReconcileLine(pair, line);
            else if (! flow->paused && flow->resume_pending)
            {
                flow->resume_pending = false;
                pipeNotifyPressure(flow, false);
            }
            return;
        }
        if (flow->paused)
            return;
        if (remaining-- == 0 || bytes >= kTunnelPayloadHandoffBytes)
        {
            pipeScheduleReplay(flow);
            return;
        }

        sbuf_t            *payload;
        routing_context_t *route = NULL;
        if (! pipe_route_queue_t_is_empty(&flow->routes) &&
            pipe_route_queue_t_front(&flow->routes)->payload == bufferqueueFront(&flow->pending))
        {
            payload = bufferqueuePopFront(&flow->pending);
            route   = pipe_route_queue_t_pull(&flow->routes).route;
            if (pipe_route_queue_t_is_empty(&flow->routes) &&
                pipe_route_queue_t_capacity(&flow->routes) >= kPipeCachedRouteSlots)
                pipe_route_queue_t_take(&flow->routes, pipe_route_queue_t_init());
        }
        else
            payload = tunnelPopStreamPiece(line, &flow->pending);
        bytes += sbufGetLength(payload);
        pipeDeliverPayload(flow, payload, route);
    }
}

static void pipeReceivePressure(pipe_flow_t *flow, bool paused)
{
    pipe_pair_t *pair = flow->pair;
    if (atomicLoadExplicit(&pair->terminal, memory_order_acquire))
    {
        pipeReconcileLine(pair, pipeReceiver(flow));
        return;
    }
    const bool locally_held = flow->resume_pending && atomicLoadRelaxed(&flow->held);
    flow->paused            = paused;
    flow->resume_pending =
        ! paused && (pipePressurePending(flow) || pipeDeliveryPending(flow) || wloopDeferPending(&flow->wake) ||
                     tunnelFeedbackPending(&flow->delivery) || bufferqueueGetEntryCount(&flow->pending) != 0);
    if (flow->resume_pending)
        pipeScheduleReplay(flow);
    else if (! paused || ! locally_held)
        pipeNotifyPressure(flow, paused);
}

static void pipetunnelDefaultUpstreamInit(tunnel_t *t, line_t *line)
{
    /* A companion starts at the wrapper, so only a local ingress can
     * deliver Init to the wrapper itself. */
    pipetunnel_line_state_t *ls = lineGetState(line, t);
    *ls                         = (pipetunnel_line_state_t) {0};
    tunnelNextUpstreamInit(t, line);
}

static void pipeFinishPeer(pipe_pair_t *pair, line_t *line)
{
    const bool upstream = line == pair->borrowed_line;
    pipePairRef(pair);
    atomicStoreExplicit(upstream ? &pair->prev_finished : &pair->next_finished, true, memory_order_release);
    pipePairDetach(pair, line);
    const pipe_send_result_t result = pipeSend(upstream ? &pair->up : &pair->down, kPipeMessageFinish, NULL);
    pipePairUnref(pair);
    if (result == kPipeSendRefused)
        pipeEscalateRefusal();
}

static void pipetunnelDefaultUpstreamFinish(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair != NULL)
        pipeFinishPeer(pair, line);
}

static void pipetunnelDefaultUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *payload)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair == NULL)
    {
        tunnelNextUpstreamPayload(t, line, payload);
        return;
    }
    assert(line == pair->borrowed_line);
    const pipe_send_result_t result = pipeSend(&pair->up, kPipeMessagePayload, payload);
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, line);
        if (result == kPipeSendRefused)
        {
            pipeEscalateRefusal();
        }
    }
    else if (pipeTakeEarlyPause(&pair->up))
        tunnelPrevDownstreamPause(t, line);
}

static void pipetunnelDefaultUpstreamPause(tunnel_t *t, line_t *line)
{
    pipetunnel_line_state_t *ls   = lineGetState(line, t);
    pipe_pair_t             *pair = ls->pair;
    if (pair == NULL)
    {
        ls->transport_paused = true;
        tunnelNextUpstreamPause(t, line);
        return;
    }
    assert(line == pair->borrowed_line);
    pipeReceivePressure(&pair->down, true);
}

static void pipetunnelDefaultUpstreamResume(tunnel_t *t, line_t *line)
{
    pipetunnel_line_state_t *ls   = lineGetState(line, t);
    pipe_pair_t             *pair = ls->pair;
    if (pair == NULL)
    {
        ls->transport_paused = false;
        tunnelNextUpstreamResume(t, line);
        return;
    }
    assert(line == pair->borrowed_line);
    pipeReceivePressure(&pair->down, false);
}

bool pipeReplayUpstreamPayload(tunnel_t *child, line_t *line, sbuf_t *payload)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    tunnel_t    *wrapper = getParentTunnel(child);
    pipe_pair_t *pair    = pipeLinePair(wrapper, line);
    assert(pair != NULL && pair->borrowed_line == line);

    /* This is the prefix of the current delivery. Submitting it back to
     * the wrapper would put it behind later carrier deliveries already
     * queued there. Post to the same worker inbox as all subsequent data. */
    pipePairRef(pair);
    const pipe_send_result_t result = pipeSend(&pair->up, kPipeMessagePayload, payload);
    if (result != kPipeSendAdmitted)
    {
        /* A migrating child cannot retire its wrapper's slot. Reconcile
         * from the source-side wake, or at Stop if admission has closed. */
        if (tunnelDispatchCanStartBatch(line))
            pipeReconcileLine(pair, line);
        else
            pipeScheduleReplay(&pair->down);
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
    else if (pipeTakeEarlyPause(&pair->up))
        tunnelPrevDownstreamPause(wrapper, line);
    /* A synchronous source Finish during Pause clears the wrapper's pair.
     * Our pair reference keeps both allocations until after this check. */
    const bool can_continue = result == kPipeSendAdmitted && ! line->aborting && pipeLinePair(wrapper, line) == pair &&
                              atomicLoadExplicit(&pair->owned_attached, memory_order_acquire) &&
                              ! atomicLoadExplicit(&pair->terminal, memory_order_acquire);
    pipePairUnref(pair);
    return can_continue;
}

static void pipetunnelDefaultDownstreamEst(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair == NULL || line == pair->borrowed_line)
    {
        tunnelPrevDownstreamEst(t, line);
        return;
    }

    const pipe_send_result_t result = pipeSend(&pair->down, kPipeMessageEst, NULL);
    if (result != kPipeSendAdmitted)
    {
        atomicStoreExplicit(&pair->terminal, true, memory_order_release);
        pipeReconcileLine(pair, line);
        if (result == kPipeSendRefused)
        {
            pipeEscalateRefusal();
        }
    }
}

static void pipetunnelDefaultDownstreamFinish(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair != NULL)
        pipeFinishPeer(pair, line);
}

static void pipetunnelDefaultDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *payload)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair == NULL || line == pair->borrowed_line)
    {
        tunnelPrevDownstreamPayload(t, line, payload);
        return;
    }
    assert(line == pair->owned_line);
    const pipe_send_result_t result = pipeSend(&pair->down, kPipeMessagePayload, payload);
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, line);
        if (result == kPipeSendRefused)
        {
            pipeEscalateRefusal();
        }
    }
    else if (pipeTakeEarlyPause(&pair->down))
        tunnelNextUpstreamPause(t, line);
}

static void pipetunnelDefaultDownstreamPause(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair == NULL || line == pair->borrowed_line)
    {
        tunnelPrevDownstreamPause(t, line);
        return;
    }
    assert(line == pair->owned_line);
    pipeReceivePressure(&pair->up, true);
}

static void pipetunnelDefaultDownstreamResume(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (pair == NULL || line == pair->borrowed_line)
    {
        tunnelPrevDownstreamResume(t, line);
        return;
    }
    assert(line == pair->owned_line);
    pipeReceivePressure(&pair->up, false);
}

static void pipetunnelDefaultOnChain(tunnel_t *t, tunnel_chain_t *tc)
{
    tunnel_t *child = pipeTunnelState(t)->child;
    tunnelchainInsert(tc, t);
    if (UNLIKELY(tunnelGetChain(t) != tc))
        return;
    tunnelBind(t, child);
    child->onChain(child, tc);
}

static void pipetunnelDefaultOnStart(tunnel_t *t)
{
    atomicStoreExplicit(&pipeTunnelState(t)->stopping, false, memory_order_release);
}

static void pipetunnelDefaultOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    pipetunnel_state_t *state = pipeTunnelState(t);

    mutexLock(&state->pairs_lock);
    /*
     * The stop transition and pair publication share this lock. Once this
     * store is visible, no later pipeTo() commit can enter the registry; every
     * pair committed before it is visited by this sweep.
     */
    atomicStoreExplicit(&state->stopping, true, memory_order_release);
    for (pipe_pair_t *pair = state->pairs; pair != NULL; pair = pair->next)
    {
        atomicStoreExplicit(&pair->terminal, true, memory_order_release);
    }
    mutexUnlock(&state->pairs_lock);
}

static void pipetunnelDefaultOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard             context;
    pipetunnel_state_t *state = pipeTunnelState(t);
    mutexLock(&state->pairs_lock);
    for (pipe_pair_t *pair = state->pairs; pair != NULL; pair = pair->next)
    {
        if (lineGetWID(pair->owned_line) == wid)
        {
            pipeCancelWake(&pair->up);
            closeDrainCancelTimer(&pair->up.finish);
        }
        if (lineGetWID(pair->borrowed_line) == wid)
        {
            pipeCancelWake(&pair->down);
            closeDrainCancelTimer(&pair->down.finish);
        }
    }
    mutexUnlock(&state->pairs_lock);
}

static pipe_pair_t *pipeFindPairForWorker(pipetunnel_state_t *state, wid_t wid, line_t **line_out)
{
    pipe_pair_t *result = NULL;
    *line_out           = NULL;

    mutexLock(&state->pairs_lock);
    for (pipe_pair_t *pair = state->pairs; pair != NULL; pair = pair->next)
    {
        if (! atomicLoadExplicit(&pair->registered, memory_order_acquire))
        {
            continue;
        }
        if (atomicLoadExplicit(&pair->borrowed_attached, memory_order_acquire) &&
            lineGetWID(pair->borrowed_line) == wid && ! pair->borrowed_line->aborting)
        {
            result    = pair;
            *line_out = pair->borrowed_line;
        }
        else if (atomicLoadExplicit(&pair->owned_attached, memory_order_acquire) &&
                 lineGetWID(pair->owned_line) == wid && ! pair->owned_line->aborting)
        {
            result    = pair;
            *line_out = pair->owned_line;
        }
        if (result != NULL)
        {
            pipePairRef(result);
            break;
        }
    }
    mutexUnlock(&state->pairs_lock);
    return result;
}

static void pipeDrainWorker(tunnel_t *t, wid_t wid)
{
    pipetunnel_state_t *state = pipeTunnelState(t);
    assert(currentThreadOwnsWorker(wid));

    for (;;)
    {
        line_t      *line = NULL;
        pipe_pair_t *pair = pipeFindPairForWorker(state, wid, &line);
        if (pair == NULL)
        {
            return;
        }
        atomicStoreExplicit(&pair->terminal, true, memory_order_release);
        pipeReconcileLine(pair, line);
        pipePairUnref(pair);
    }
}

static void pipetunnelDefaultOnStop(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    pipetunnel_state_t *state = pipeTunnelState(t);
    discard             context;
    if (state->pairs != NULL)
    {
        LOGF("PipeTunnel: final stop reached with live cross-worker pairs");
        abortProgramNow(1);
    }
}

static void pipetunnelDefaultOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    pipeDrainWorker(t, wid);
}

tunnel_t *pipetunnelCreate(tunnel_t *child)
{
    /* Both participants are inserted and indexed independently. */
    tunnel_t *pt = tunnelCreate(tunnelGetNode(child), sizeof(pipetunnel_state_t), sizeof(pipetunnel_line_state_t));
    if (! pt)
    {
        return NULL;
    }

    pipetunnel_state_t *state = pipeTunnelState(pt);
    *state                    = (pipetunnel_state_t) {.child = child};
    atomic_init(&state->stopping, false);
    if (! mutexTryInit(&state->pairs_lock))
    {
        tunnelDestroy(pt);
        return NULL;
    }
    state->pairs_lock_initialized = true;

    pt->fnInitU          = &pipetunnelDefaultUpstreamInit;
    pt->fnPayloadU       = &pipetunnelDefaultUpstreamPayload;
    pt->fnPayloadD       = &pipetunnelDefaultDownstreamPayload;
    pt->fnEstD           = &pipetunnelDefaultDownstreamEst;
    pt->fnFinishU        = &pipetunnelDefaultUpstreamFinish;
    pt->fnFinishD        = &pipetunnelDefaultDownstreamFinish;
    pt->fnPauseU         = &pipetunnelDefaultUpstreamPause;
    pt->fnPauseD         = &pipetunnelDefaultDownstreamPause;
    pt->fnResumeU        = &pipetunnelDefaultUpstreamResume;
    pt->fnResumeD        = &pipetunnelDefaultDownstreamResume;
    pt->onLineCleanup    = &pipeCleanup;
    pt->onChain          = &pipetunnelDefaultOnChain;
    pt->onStart          = &pipetunnelDefaultOnStart;
    pt->onQuiesceRequest = &pipetunnelDefaultOnQuiesceRequest;
    pt->onStop           = &pipetunnelDefaultOnStop;
    pt->onWorkerQuiesce  = &pipetunnelDefaultOnWorkerQuiesce;
    pt->onWorkerStop     = &pipetunnelDefaultOnWorkerStop;
    pt->onDestroy        = &pipetunnelDestroy;
    return pt;
}

void pipetunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    pipetunnel_state_t *state = pipeTunnelState(t);
    assert(state->pairs == NULL);
    if (UNLIKELY(state->pairs != NULL))
    {
        LOGF("PipeTunnel: destroyed while active pairs remain in registry");
        abortProgramNow(1);
    }
    if (state->pairs_lock_initialized)
    {
        mutexDestroy(&state->pairs_lock);
        state->pairs_lock_initialized = false;
    }
    tunnelOwnedChildDestroy(state->child);
    state->child = NULL;
    tunnelDestroy(t);
}

static void pipeTunnelLogWIDViolation(const char *reason, tunnel_t *parent_tunnel, line_t *line, wid_t wid_to)
{
    LOGE("PipeTunnel: %s, line: %p, tunnel: %p", reason, (void *) line, (void *) parent_tunnel);
    LOGE("PipeTunnel: WID: %d, line WID: %d , to WID: %d",
         workerWIDForLog(getWID()),
         workerWIDForLog(lineGetWID(line)),
         workerWIDForLog(wid_to));
}

bool pipeIsCompanion(tunnel_t *child, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    tunnel_t *wrapper = getParentTunnel(child);
    if (wrapper == NULL || wrapper->onChain != pipetunnelDefaultOnChain)
        return false;
    const pipetunnel_line_state_t *state = lineGetState(line, wrapper);
    return state->role == kPipeLineOwned;
}

bool pipeCanReply(tunnel_t *child, line_t *line)
{
    if (! lineCanStartWork(line, child) || ! tunnelCanSend(child, line, false))
        return false;
    tunnel_t *wrapper = getParentTunnel(child);
    if (! wrapper || wrapper->onChain != pipetunnelDefaultOnChain)
        return true;
    const pipe_pair_t *pair = pipeLinePair(wrapper, line);
    if (! pair)
        return tunnelCanSend(wrapper, line, false);
    return line == pair->owned_line && atomicLoadExplicit(&pair->borrowed_attached, memory_order_acquire) &&
           ! atomicLoadExplicit(&pair->prev_finished, memory_order_acquire) &&
           ! atomicLoadExplicit(&pair->terminal, memory_order_acquire);
}

void pipeClaimReservation(tunnel_t *child, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    pipe_pair_t *pair = pipeLinePair(getParentTunnel(child), line);
    assert(pair && line == pair->owned_line && pair->release);
    pair->release = NULL;
}

bool pipeTo(tunnel_t *t, line_t *line, wid_t wid_to)
{
    return pipeToWithReservation(t, line, wid_to, NULL);
}

bool pipeToWithReservation(tunnel_t *t, line_t *line, wid_t wid_to, PipeReleaseReservationFn release)
{
    tunnel_t                *parent = getParentTunnel(t);
    pipetunnel_state_t      *state  = pipeTunnelState(parent);
    pipetunnel_line_state_t *source = lineGetState(line, parent);
    const wid_t              wid    = lineGetWID(line);

    if (UNLIKELY(! lineIsOnCurrentWorker(line)))
    {
        pipeTunnelLogWIDViolation("pipe source line is not owned by the calling worker", parent, line, wid_to);
        return false;
    }
    if (UNLIKELY(! workerWIDIsRegistered(wid_to) || wid_to == wid ||
                 atomicLoadExplicit(&state->stopping, memory_order_acquire)))
    {
        pipeTunnelLogWIDViolation("pipe target must be a different active event worker", parent, line, wid_to);
        return false;
    }
    if (line->creator == NULL || ! lineCanStartWork(line, parent) || ! tunnelDispatchAdmitCallback(line, t))
        return false;
    if (source->pair != NULL)
    {
        LOGE("PipeTunnel: source line %p is already attached to a cross-worker pair", (void *) line);
        return false;
    }
    const address_context_t *destination = lineGetDestinationAddressContext(line);
    const uint8_t            offer       = addresscontextGetTransportOffer(destination);
    if (offer == 0)
    {
        tunnelLogTransportRefusal(t, destination, kAddressContextTransportBoth);
        return false;
    }

#ifdef WW_PIPE_TUNNEL_TEST_SEAM
    /* Deterministically lets a test place PreStop between the fast rejection
     * and the in-lock publication decision. */
    pipeTunnelAfterFastStopCheckTestSeam(parent, line);
#endif

    pipe_pair_t *pair = memoryAllocateZero(sizeof(*pair));

    line_t *owned = lineCreateForWorker(wid, tunnelGetChain(t), wid_to);
    lineCopyIngressContext(owned, line);
    const line_mark_t *mark = lineGetMark(line);
    if (mark != NULL)
        lineSetMark(owned, mark);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(owned), offer);

    /* Stage all metadata without publishing either line state. */
    *pair = (pipe_pair_t) {
        .wrapper       = parent,
        .borrowed_line = line,
        .owned_line    = owned,
        .release       = release,
    };
    atomic_init(&pair->refs, 0);
    atomic_init(&pair->borrowed_attached, false);
    atomic_init(&pair->owned_attached, false);
    atomic_init(&pair->registered, false);
    atomic_init(&pair->terminal, false);
    atomic_init(&pair->prev_finished, false);
    atomic_init(&pair->next_finished, false);
    pair->up.pair   = pair;
    pair->down.pair = pair;
    atomic_init(&pair->up.held, false);
    pair->down.paused = source->transport_paused;
    atomic_init(&pair->down.held, pair->down.paused);
    bufferqueueInitEmpty(&pair->up.pending);
    bufferqueueInitEmpty(&pair->down.pending);

    mutexLock(&state->pairs_lock);
    if (UNLIKELY(atomicLoadExplicit(&state->stopping, memory_order_acquire)))
    {
        mutexUnlock(&state->pairs_lock);
        /* The owned line has never been initialized or published. The source
         * remains borrowed and untouched. lineReleaseUnregistered() releases copied user
         * metadata through the normal line reclamation path. */
        lineReleaseUnregistered(owned);
        memoryFree(pair);
        return false;
    }

    /* Registry, both attachments, and their physical references become
     * observable as one lock-linearized commit. */
    atomicStoreU32Relaxed(&pair->refs, 4); /* registry, two sides, this function */
    atomicStoreExplicit(&pair->borrowed_attached, true, memory_order_relaxed);
    atomicStoreExplicit(&pair->owned_attached, true, memory_order_relaxed);
    atomicStoreExplicit(&pair->registered, true, memory_order_relaxed);
    lineRef(line);
    lineRef(owned); // Still exclusively held here, before the first post to wid_to.
    *source                         = (pipetunnel_line_state_t) {.pair = pair, .role = kPipeLineBorrowed};
    pipetunnel_line_state_t *target = lineGetState(owned, parent);
    *target                         = (pipetunnel_line_state_t) {.pair = pair, .role = kPipeLineOwned};
    /* Keep a failed first post invisible to Stop. The destination can
     * already be executing on success, with both slots and holds ready.
     * Its unregister path takes the publication lock before dropping the
     * registry reference. Later posts use cleanup-on-refusal instead. */
    const WorkerMessageCallback init = pair->down.paused ? pipeOnInitPaused : pipeOnInit;
    pipePairRef(pair);
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueRetainOnRefusal(wid_to, init, cleanupQueuedPipeMessage, &pair->up, NULL, NULL);
    const bool admitted = result == kWorkerMessageSubmitAccepted;
    if (admitted)
    {
        pair->next = state->pairs;
        if (state->pairs != NULL)
            state->pairs->prev = pair;
        state->pairs = pair;
    }
    else
        atomicStoreExplicit(&pair->registered, false, memory_order_relaxed);
    mutexUnlock(&state->pairs_lock);

    if (! admitted)
    {
        LOGE("PipeTunnel: failed to admit required Init from worker %d to worker %d",
             workerWIDForLog(wid),
             workerWIDForLog(wid_to));
        assert(result == kWorkerMessageSubmitRejectedCallerRetains);
        pipePairUnref(pair); // Refused post
        pipePairUnref(pair); // Unpublished registry slot
        pipePairDetach(pair, line);
        source->transport_paused = pair->down.paused;
        pipePairDetach(pair, owned);
        lineReleaseUnregistered(owned); // No owner-worker callback ever received it.
        pipeEscalateRefusal();
    }
    pipePairUnref(pair);
    return admitted;
}
