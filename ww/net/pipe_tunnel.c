#include "pipe_tunnel.h"

/* Cross-worker pipe forwarding with one explicit owner for each pair. */

#include "close_drain.h"
#include "global_state.h"
#include "line.h"
#include "loggers/internal_logger.h"
#include "managers/node_manager.h"
#include "managers/signal_manager.h"
#include "tunnel.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "tunnel_stream.h"

typedef struct pipe_pair_s pipe_pair_t;

enum
{
    kPipeReplayEntries = 64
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
} pipetunnel_line_state_t;

typedef struct pipetunnel_state_s
{
    tunnel_t    *child;
    pipe_pair_t *pairs;
    wmutex_t     pairs_lock;
    atomic_bool  stopping;
    bool         pairs_lock_initialized;
} pipetunnel_state_t;

typedef struct pipe_flow_s
{
    // A worker wake tells the producer to sample the latest published level.
    atomic_bool held;
    atomic_bool recheck_posted;
    // The following fields belong to the receiving worker.
    size_t                 replay_bytes;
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
    bool                     datagram; // Fixed for both directions before publication.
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
    kPipeMessageEst,
    kPipeMessageFinish,
    kPipeMessageAbort,
    kPipeMessagePayload,
    kPipeMessageRecheck,
} pipe_message_type_t;

typedef enum pipe_send_result_e
{
    kPipeSendAdmitted,
    kPipeSendAlreadyTerminal,
    kPipeSendRefused,
} pipe_send_result_t;

static void               pipeReconcileLine(pipe_pair_t *pair, line_t *line);
static pipe_send_result_t pipeSend(pipe_flow_t *flow, pipe_message_type_t type, sbuf_t *payload);
static void               pipeEscalateRefusal(void);
static void               pipePublishHold(pipe_flow_t *flow, bool paused);
static void               pipeCheckConsumer(pipe_flow_t *flow);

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
    // A reply already in flight must not recreate this reader's hold.
    atomicStoreRelaxed(&incoming->held, false);
    closeDrainEnd(&incoming->finish);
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
    discard      arg3;
    pipe_flow_t *flow    = arg1;
    pipe_pair_t *pair    = flow->pair;
    sbuf_t      *payload = arg2;

    /* Leave remaining attachments for worker Stop. Cancellation can run
     * on the destination worker before the sender's close returns. */
    atomicStoreExplicit(&pair->terminal, true, memory_order_release);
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

/* The wrapper owns an advisory hold on the producer's line. Keep its input
 * open so already admitted data crosses the pipe in FIFO order. */
static void pipeSyncSource(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(pipeOpposite(flow));
    const bool   up   = flow == &pair->up;
    if (atomicLoadExplicit(&flow->held, memory_order_acquire))
        tunnelHoldPressure(pair->wrapper, line, up);
    else
        tunnelReleaseInput(pair->wrapper, line, up);
}

static bool pipeDeliveryPending(pipe_flow_t *flow)
{
    return tunnelPayloadPending(pipeReceiver(flow), flow == &flow->pair->up);
}

/* Enter the receiving wrapper through normal dispatch. WW owns a parked
 * post and charges it to this worker's line until entry or cancellation.
 * The message still holds both allocations through the association check. */
static void pipeReceivePayload(pipe_flow_t *flow, sbuf_t *payload)
{
    pipe_pair_t *pair = flow->pair;
    lineDeliverPayload(pipeReceiver(flow),
                       flow == &pair->up ? tunnelUpstreamPayload : tunnelDownstreamPayload,
                       pair->wrapper,
                       payload);
    pipeCheckConsumer(flow);
}

static void pipeFinishExpired(close_drain_t *finish)
{
    pipe_flow_t *flow = container_of(finish, pipe_flow_t, finish);
    pipe_pair_t *pair = flow->pair;
    LOGW("PipeTunnel: closing with %zu parked bytes after the finish drain deadline",
         lineQueuedCost(pipeReceiver(flow), flow == &pair->up).bytes);
    tunnelFailLine(pair->wrapper, pipeReceiver(flow));
}

static void pipeReceiveFinish(pipe_pair_t *pair, line_t *line, pipe_flow_t *flow)
{
    if (pipeDeliveryPending(flow))
    {
        /* The source already detached. Only the still-live receiving side can
         * resume these payloads; keep its ordered Finish behind them. */
        closeDrainBegin(&flow->finish, NULL, pipeFinishExpired);
        if (closeDrainArm(&flow->finish, getWorkerLoop(lineGetWID(line))) &&
            tunnelNotifyDelivery(pair->wrapper, line, flow == &pair->up, false))
        {
#ifdef WW_PIPE_TUNNEL_TEST_SEAM
            pipeTunnelDrainStartedTestSeam(&flow->finish);
#endif
            // The detached reader discarded its replies. Its producer may
            // need to read ACKs before this direction can finish draining.
            pipeSyncSource(pipeOpposite(flow));
            return;
        }
        tunnelFailLine(pair->wrapper, line);
        return;
    }
    pipeReconcileLine(pair, line);
}

/* The message owns the pair independently of the receiving attachment. */
static void pipeApplyMessage(pipe_flow_t *flow, pipe_message_type_t type, sbuf_t *payload)
{
    pipe_pair_t *pair = flow->pair;
    tunnel_t    *t    = pair->wrapper;
    line_t      *line = pipeReceiver(flow);
    if (type == kPipeMessageInit)
        pipeEnsureCreator(pair, line);
    if (! pipeMessageLineIsUsable(pair, line) || ! tunnelDispatchHasTime(line))
    {
        pipeDiscardPayload(payload);
    }
    else
    {
        switch (type)
        {
        case kPipeMessageInit:
            pipeSyncSource(&pair->down);
            tunnelNextUpstreamInit(t, line);
            if (pipeMessageLineIsUsable(pair, line))
                pipeCheckConsumer(flow);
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
            pipeReceivePayload(flow, payload);
            break;
        case kPipeMessageRecheck:
            // Acquire all stores coalesced behind this wake, including a
            // release immediately followed by a fresh hold.
            discard atomicExchangeExplicit(&pipeOpposite(flow)->recheck_posted, false, memory_order_acq_rel);
            pipeSyncSource(pipeOpposite(flow));
            break;
        }
    }

    pipePairUnref(pair);
}

#define PIPE_RECEIVER(name, type)                                                                                      \
    static void name(void *worker, void *arg1, void *arg2, void *arg3)                                                 \
    {                                                                                                                  \
        discard worker;                                                                                                \
        discard arg3;                                                                                                  \
        pipeApplyMessage(arg1, type, arg2);                                                                            \
    }

PIPE_RECEIVER(pipeOnInit, kPipeMessageInit)
PIPE_RECEIVER(pipeOnEst, kPipeMessageEst)
PIPE_RECEIVER(pipeOnFinish, kPipeMessageFinish)
PIPE_RECEIVER(pipeOnAbort, kPipeMessageAbort)
PIPE_RECEIVER(pipeOnPayload, kPipeMessagePayload)
PIPE_RECEIVER(pipeOnRecheck, kPipeMessageRecheck)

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
        [kPipeMessageRecheck] = pipeOnRecheck,
    };
    /* Init uses a separate publication transaction. A bad kind here
     * must never reach the worker queue with a missing callback. */
    if (UNLIKELY((unsigned) type >= ARRAY_SIZE(callbacks) || callbacks[type] == NULL))
    {
        LOGF("PipeTunnel: message kind %d has no registered callback", (int) type);
        abortProgramNow(1);
    }
    line_t *line_to = pipeReceiver(flow);
    pipePairRef(pair);
    if (sendWorkerMessageForceQueueWithCleanup(
            lineGetWID(line_to), callbacks[type], cleanupQueuedPipeMessage, flow, payload, NULL) ==
        kWorkerMessageSubmitAccepted)
        return kPipeSendAdmitted;
    return kPipeSendRefused;
}

static pipe_pair_t *pipeLinePair(tunnel_t *t, line_t *line)
{
    pipetunnel_line_state_t *ls = lineGetState(line, t);
    return ls->pair;
}

static void pipePublishHold(pipe_flow_t *flow, bool paused)
{
    pipe_pair_t *pair = flow->pair;
    if (atomicLoadRelaxed(&flow->held) == paused)
        return;
    atomicStoreExplicit(&flow->held, paused, memory_order_release);
    if (atomicLoadExplicit(flow == &pair->down ? &pair->next_finished : &pair->prev_finished, memory_order_acquire))
        return;
    if (atomicExchangeExplicit(&flow->recheck_posted, true, memory_order_acq_rel))
        return;
    const pipe_send_result_t result = pipeSend(pipeOpposite(flow), kPipeMessageRecheck, NULL);
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, pipeReceiver(flow));
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
}

/* Only the receiving wrapper waits for its local consumer. The opposite
 * direction posts work already accepted on the producing worker, including
 * data admitted before a hold reached that worker. */
static tunnel_readiness_t pipeCheckPayload(tunnel_t *t, line_t *line, bool up)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (! pair || up != (line == pair->owned_line))
        return kPayloadReady;
    pipe_flow_t *flow = up ? &pair->up : &pair->down;
    if (atomicLoadExplicit(&pair->terminal, memory_order_acquire) ||
        (closeDrainIsActive(&flow->finish) && ! closeDrainTimeRemaining(&flow->finish)))
        return kPayloadImpossible;
    return tunnelConsumerPaused(t, line, up) || tunnelNeighborPayloadBlocked(t, line, up) ? kPayloadBlocked
                                                                                          : kPayloadReady;
}

static tunnel_readiness_t pipeCheckUpstream(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard buf;
    discard plan;
    return pipeCheckPayload(t, line, true);
}

static tunnel_readiness_t pipeCheckDownstream(tunnel_t *t, line_t *line, const sbuf_t *buf, tunnel_payload_plan_t *plan)
{
    discard buf;
    discard plan;
    return pipeCheckPayload(t, line, false);
}

static void pipeParkPayload(tunnel_t *t, line_t *line, const tunnel_payload_plan_t *plan)
{
    discard      plan;
    pipe_pair_t *pair = pipeLinePair(t, line);
    const bool   up   = line == pair->owned_line;
    // Waiting for all delivery here would include our own parked head.
    if (! tunnelNotifyWritable(t, line, up, false))
    {
        tunnelFailLine(t, line);
        return;
    }
    pipePublishHold(up ? &pair->up : &pair->down, true);
}

static const tunnel_payload_admission_t pipeAdmissionUpstream = {
    .check = pipeCheckUpstream,
    .park  = pipeParkPayload,
};

static const tunnel_payload_admission_t pipeAdmissionDownstream = {
    .check = pipeCheckDownstream,
    .park  = pipeParkPayload,
};

/* A live pair owes the other worker the current permission even when
 * no data moves. Observe every insertion, including several messages in
 * one worker wake. A short wait behind Init can stay below both thresholds.
 * Once held, release only after the last handoff has settled. */
static void pipeCheckConsumer(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(flow);
    if (! pipeMessageLineIsUsable(pair, line))
        return;
    const bool up      = flow == &pair->up;
    tunnel_t  *t       = pair->wrapper;
    const bool pending = pipeDeliveryPending(flow);
    if (closeDrainIsActive(&flow->finish) && ! pending)
    {
        pipeReconcileLine(pair, line);
        return;
    }
    if (! tunnelCanSend(t, line, up))
        return;
    if (! tunnelNotifyPressure(t, line, up, false) || (pending && ! tunnelNotifyDelivery(t, line, up, false)))
    {
        tunnelFailLine(t, line);
        return;
    }
    const bool backlog = pending && (atomicLoadRelaxed(&flow->held) || linePayloadParked(line, up) ||
                                     lineQueuedPayloadCount(line, up) > tunnelReceiverPayloadCount(t, line, up) ||
                                     tunnelPayloadBatchShouldYield(line, up, kPipeReplayEntries));
    pipePublishHold(flow, backlog || tunnelConsumerPaused(t, line, up));
}

static void pipeProgress(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    const bool   up   = line == pair->owned_line;
    pipe_flow_t *flow = up ? &pair->up : &pair->down;
    if (closeDrainIsActive(&flow->finish) && ! closeDrainTimeRemaining(&flow->finish))
    {
        pipeFinishExpired(&flow->finish);
        return;
    }
    if (tunnelNotified(t, line, up, kNotifyWritable))
        tunnelWakePayload(t, line, up);
    pipeCheckConsumer(flow);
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

/* Split on the producer before a worker message can retain an oversized
 * backing. UDP and unresolved offers always retain one whole record. */
static pipe_send_result_t pipePostPayload(pipe_flow_t *flow, sbuf_t *payload)
{
    if (flow->pair->datagram)
        return pipeSend(flow, kPipeMessagePayload, payload);

    line_t *source = pipeReceiver(pipeOpposite(flow));
    while (payload)
    {
        sbuf_t                  *piece  = tunnelTakeStreamPiece(source, &payload);
        const pipe_send_result_t result = pipeSend(flow, kPipeMessagePayload, piece);
        if (result != kPipeSendAdmitted)
        {
            if (payload)
                lineReuseBuffer(source, payload);
            return result;
        }
    }
    return kPipeSendAdmitted;
}

static input_result_t pipePayload(tunnel_t *t, line_t *line, input_t *input, bool up)
{
    if (! inputHasItem(input))
        return kInputReady; // End of a bounded replay turn.
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (! pair)
    {
        inputForward(input);
        return kInputReady;
    }
    pipe_flow_t *flow = up ? &pair->up : &pair->down;
    if (line == pipeReceiver(flow))
    {
        const size_t length = inputLength(input);
        inputForward(input);
        // A delayed entry may have parked the first local handoff with
        // no pressure from the consumer. Its original message has returned.
        if (linePayloadParked(line, up))
            pipeCheckConsumer(flow);
        if (! tunnelReceiverPayloadPending(t, line, up))
            flow->replay_bytes = 0;
        else if (length >= kTunnelPayloadHandoffBytes - flow->replay_bytes)
        {
            flow->replay_bytes = 0;
            tunnelYieldInput(t, line, up);
            return kInputBlocked;
        }
        else
            flow->replay_bytes += length;
        return kInputReady;
    }

    const pipe_send_result_t result = pipePostPayload(flow, inputTake(input));
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, line);
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
    else if (atomicLoadRelaxed(&flow->held))
        pipeSyncSource(flow);
    return kInputReady;
}

static input_result_t pipetunnelDefaultUpstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    return pipePayload(t, line, input, true);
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
    const pipe_send_result_t result = pipePostPayload(&pair->up, payload);
    if (result != kPipeSendAdmitted)
    {
        /* A migrating child cannot retire its wrapper's slot. Reconcile
         * from the source-side wake, or at Stop if admission has closed. */
        if (tunnelDispatchCanStartBatch(line))
            pipeReconcileLine(pair, line);
        else if (! tunnelRequestTurn(wrapper, line, false, false))
            // The local close or worker Stop now owns reconciliation.
            atomicStoreExplicit(&pair->terminal, true, memory_order_release);
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
    else if (atomicLoadRelaxed(&pair->up.held))
        pipeSyncSource(&pair->up);
    // Our pair reference keeps both allocations through the association check.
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

static input_result_t pipetunnelDefaultDownstreamPayload(tunnel_t *t, line_t *line, input_t *input)
{
    return pipePayload(t, line, input, false);
}

tunnel_t *pipetunnelGetChild(tunnel_t *wrapper)
{
    assert(wrapper != NULL && wrapper->is_pipe_wrapper);
    return pipeTunnelState(wrapper)->child;
}

static bool pipetunnelDescribe(tunnel_t *t, topology_t *graph)
{
    return topologyAfter(graph, t, pipetunnelGetChild(t));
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
            tunnelCancelNotify(
                t, pair->owned_line, true, kNotifyDelivery | kNotifyPressure | kNotifyWritable | kNotifyTurn);
            closeDrainCancelTimer(&pair->up.finish);
        }
        if (lineGetWID(pair->borrowed_line) == wid)
        {
            tunnelCancelNotify(
                t, pair->borrowed_line, false, kNotifyDelivery | kNotifyPressure | kNotifyWritable | kNotifyTurn);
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
    pt->onLineCleanup    = &pipeCleanup;
    pt->onProtocolProgress = pipeProgress;
    pt->payloadAdmissionU  = &pipeAdmissionUpstream;
    pt->payloadAdmissionD  = &pipeAdmissionDownstream;
    pt->is_pipe_wrapper  = true;
    pt->onDescribe       = &pipetunnelDescribe;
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
    if (wrapper == NULL || ! wrapper->is_pipe_wrapper)
        return false;
    const pipetunnel_line_state_t *state = lineGetState(line, wrapper);
    return state->role == kPipeLineOwned;
}

bool pipeCanReply(tunnel_t *child, line_t *line)
{
    if (! lineCanStartWork(line, child) || ! tunnelCanSend(child, line, false))
        return false;
    tunnel_t *wrapper = getParentTunnel(child);
    if (! wrapper || ! wrapper->is_pipe_wrapper)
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
    tunnel_t           *parent = getParentTunnel(t);
    pipetunnel_state_t *state  = pipeTunnelState(parent);
    const wid_t         wid    = lineGetWID(line);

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
    pipetunnel_line_state_t *source = lineGetState(line, parent);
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
    // A flexible offer can still select UDP after migration. Keep the
    // records whole even if the child later narrows its own live offer.
    const bool datagram = (offer & kAddressContextTransportUdp) != 0;
    if (datagram)
        *lineGetDestinationAddressContext(owned) = addresscontextSnapshot(destination);
    else
        addresscontextSetTransportOffer(lineGetDestinationAddressContext(owned), offer);

    /* Stage all metadata without publishing either line state. */
    *pair = (pipe_pair_t) {
        .wrapper       = parent,
        .borrowed_line = line,
        .owned_line    = owned,
        .release       = release,
        .datagram      = datagram,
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
    atomic_init(&pair->up.recheck_posted, false);
    atomic_init(&pair->down.recheck_posted, false);
    atomic_init(&pair->up.held, false);
    atomic_init(&pair->down.held, tunnelConsumerPaused(parent, line, false));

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
    pipePairRef(pair);
    const worker_message_submit_result_e result =
        sendWorkerMessageForceQueueRetainOnRefusal(wid_to, pipeOnInit, cleanupQueuedPipeMessage, &pair->up, NULL, NULL);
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
        pipePairDetach(pair, owned);
        lineReleaseUnregistered(owned); // No owner-worker callback ever received it.
        pipeEscalateRefusal();
    }
    else
    {
        // The local child no longer receives the borrowed line's traffic.
        tunnelRequireControlInput(parent, line, true, true);
        tunnelRequireControlInput(parent, line, false, true);
        pipeCheckConsumer(&pair->down);
    }
    pipePairUnref(pair);
    return admitted;
}
