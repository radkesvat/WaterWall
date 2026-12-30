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
    kPipeReplayEntries = 64,
    kPipeWindow        = 4U << 20,
    kPipeLowWater      = 2U << 20
};

#ifdef WW_PIPE_TUNNEL_TEST_SEAM
void pipeTunnelWindowChangedTestSeam(bool upstream, size_t before, size_t after);
void pipeTunnelAfterFastStopCheckTestSeam(tunnel_t *wrapper, line_t *source_line);
void pipeTunnelDrainStartedTestSeam(close_drain_t *finish);
void pipeTunnelRegisteredTestSeam(tunnel_t *wrapper, line_t *line);
#endif

typedef struct pipetunnel_line_state_s
{
    pipe_pair_t *pair;
} pipetunnel_line_state_t;

typedef struct pipetunnel_state_s
{
    tunnel_t    *child;
    pipe_pair_t *pairs;
    wmutex_t     pairs_lock;
    atomic_bool  stopping;
} pipetunnel_state_t;

typedef struct pipe_flow_s
{
    // A worker wake tells the producer to sample the latest published level.
    atomic_bool held;
    atomic_bool recheck_posted;
    atomic_bool reader_gone;
    atomic_bool wake_on_empty; // An indivisible record may need more than half the window.
    // The producer alone adds. A posted message or the receiving
    // wrapper owns each charge until forwarding or disposal.
    atomic_u32_t in_flight;
    // Sender only. A capacity hold closes input even under advisory pressure.
    bool waiting;
    // Written once by the sender before posting Finish. Only that
    // message reads it on the receiver. It never suppresses a Payload.
    line_failure_t finish_cause;
    // The following fields belong to the receiving worker.
    size_t                 parked_charge;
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
    atomic_u32_t             failure; // First published cause. Any nonzero value is terminal on both workers.
};

typedef enum pipe_message_type_e
{
    kPipeMessageInit,
    kPipeMessageEst,
    kPipeMessageFinish,
    kPipeMessagePayload,
    kPipeMessageRecheck,
} pipe_message_type_t;

typedef enum pipe_send_result_e
{
    kPipeSendAdmitted,
    kPipeSendCapacity,
    kPipeSendAlreadyTerminal,
    kPipeSendRefused,
} pipe_send_result_t;

static void               pipeReconcileLine(pipe_pair_t *pair, line_t *line);
static pipe_send_result_t pipePost(pipe_flow_t *flow, WorkerMessageCallback receive, sbuf_t *payload);
static void               pipeOnAbort(void *worker, void *arg1, void *arg2, void *arg3);
static void               pipeEscalateRefusal(void);
static void               pipeCheckConsumer(pipe_flow_t *flow);
static void               pipeSyncSource(pipe_flow_t *flow);

static line_failure_t pipeFailure(const pipe_pair_t *pair)
{
    return (line_failure_t) atomicLoadU32Explicit(&pair->failure, memory_order_acquire);
}

/* Publish the cause with the stop decision. An older queued message can
 * observe it before the explicit Abort wake reaches the other worker. */
static bool pipeFail(pipe_pair_t *pair, line_failure_t cause)
{
    assert(cause != kLineFailureNone);
    uint32_t expected = kLineFailureNone;
    return atomicCompareExchangeU32Explicit(
        &pair->failure, &expected, cause, memory_order_acq_rel, memory_order_acquire);
}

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

/* The same reservation covers the inbox and the wrapper's queued event.
 * Use a positive record cost even for a zero-length datagram. */
static size_t pipeCharge(const sbuf_t *buf)
{
    const size_t storage = sbufGetQueueCharge(buf);
    return storage > kPipeWindow ? SIZE_MAX : storage + tunnelQueuedEventSize();
}

static bool pipeReaderGone(pipe_flow_t *flow)
{
    return atomicLoadExplicit(&flow->reader_gone, memory_order_acquire);
}

static bool pipeRefund(pipe_flow_t *flow, size_t charge)
{
    const uint32_t before = atomicSubU32Explicit(&flow->in_flight, (uint32_t) charge, memory_order_acq_rel);
    if (UNLIKELY(before < charge))
    {
        LOGF("PipeTunnel: outstanding payload charge underflow");
        abortProgramNow(1);
    }
    const size_t after = before - charge;
#ifdef WW_PIPE_TUNNEL_TEST_SEAM
    pipeTunnelWindowChangedTestSeam(flow == &flow->pair->up, before, after);
#endif
    // Whole records can need more than the space available at low water.
    return (before > kPipeLowWater && after <= kPipeLowWater) ||
           (after == 0 && atomicLoadRelaxed(&flow->wake_on_empty));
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
    if (UNLIKELY(registered || borrowed_attached || owned_attached || atomicLoadU32Relaxed(&pair->up.in_flight) ||
                 atomicLoadU32Relaxed(&pair->down.in_flight)))
    {
        LOGF("PipeTunnel: final pair release with live attachments, registration or payload");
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
    // A parked message no longer has a worker callback to refund it.
    if (incoming->parked_charge)
        discard pipeRefund(incoming, incoming->parked_charge);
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
    if (reason == kLineCleanupAbort && pipeFail(pair, line->failure.cause))
    {
        const bool borrowed = line == pair->borrowed_line;
        if (atomicLoadExplicit(borrowed ? &pair->owned_attached : &pair->borrowed_attached, memory_order_acquire) &&
            pipePost(borrowed ? &pair->up : &pair->down, pipeOnAbort, NULL) == kPipeSendRefused)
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

static bool pipeSideAttached(const pipe_pair_t *pair, const line_t *line)
{
    return atomicLoadExplicit(line == pair->borrowed_line ? &pair->borrowed_attached : &pair->owned_attached,
                              memory_order_acquire);
}

static void pipeReconcileLine(pipe_pair_t *pair, line_t *line)
{
    assert(lineIsOnCurrentWorker(line));
    if (! pipeSideAttached(pair, line))
        return;

    pipeEnsureCreator(pair, line);
    const line_failure_t failure = pipeFailure(pair);
    if (failure != kLineFailureNone)
        tunnelFailLineWithCause(pair->wrapper, line, failure, 0);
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

static void pipeDiscardPayload(pipe_flow_t *flow, sbuf_t *payload)
{
    if (payload != NULL)
    {
        /* The buffer originated on the opposite worker. Destruction is
         * provenance-safe from either immediate or late cleanup context. */
        discard pipeRefund(flow, pipeCharge(payload));
        sbufDestroy(payload);
    }
}

static void cleanupQueuedPipeMessage(void *arg1, void *arg2, void *arg3, worker_message_cancel_reason_e reason)
{
    discard      arg3;
    pipe_flow_t *flow    = arg1;
    pipe_pair_t *pair    = flow->pair;
    sbuf_t      *payload = arg2;

    /* Leave remaining attachments for worker Stop. Cancellation can run
     * on the destination worker before the sender's close returns. */
    pipeFail(pair,
             reason == kWorkerMessageCancelEnqueueFailure || reason == kWorkerMessageCancelTargetUnavailable
                 ? kLineFailureDelivery
                 : kLineFailureShutdown);
    pipeDiscardPayload(flow, payload);
    pipePairUnref(pair);
}

/* Abort bypasses ordinary admission. An earlier message may already have
 * observed the failure and retired the receiving side. */
static void pipeOnAbort(void *worker, void *arg1, void *arg2, void *arg3)
{
    discard      worker;
    discard      arg2;
    discard      arg3;
    pipe_flow_t *flow = arg1;
    pipe_pair_t *pair = flow->pair;
    assert(pipeFailure(pair) != kLineFailureNone);
    pipeReconcileLine(pair, pipeReceiver(flow));
    pipePairUnref(pair);
}

static bool pipePrepareReceiver(pipe_pair_t *pair, line_t *line)
{
    if (! pipeSideAttached(pair, line))
    {
        // Discard late replies after orderly Finish without interrupting
        // earlier traffic still being delivered to the surviving side.
        if (! pipeReaderGone(line == pair->borrowed_line ? &pair->down : &pair->up))
            pipeFail(pair, kLineFailureDelivery);
        return false;
    }
    const line_failure_t failure = pipeFailure(pair);
    if (failure != kLineFailureNone)
    {
        tunnelFailLineWithCause(pair->wrapper, line, failure, 0);
        return false;
    }

    // A pending local close can seal the slot before cleanup. Leave it
    // attached until it sends its own terminal notification.
    assert(((pipetunnel_line_state_t *) lineGetState(line, pair->wrapper))->pair == pair);
    return lineCanStartWork(line, pair->wrapper);
}

static bool pipeDeliveryPending(pipe_flow_t *flow)
{
    return tunnelPayloadPending(pipeReceiver(flow), flow == &flow->pair->up);
}

/* Only the receiving wrapper gates deliveries. A delivery notification
 * would include our own held input, so wait on the next handoff instead. */
static void pipeHoldIfBlocked(tunnel_t *t, line_t *line, bool up)
{
    if (! tunnelConsumerPaused(t, line, up) && ! tunnelNeighborPayloadBlocked(t, line, up))
        return;
    if (! tunnelCanSend(t, line, up))
        return;
    tunnelHoldInput(t, line, up);
    if (! tunnelNotifyWritable(t, line, up, false))
        tunnelFailLine(t, line);
}

/* The wrapper's current turn owns the hold. Submitting to the same
 * slot leaves the actual delivery ordered behind earlier posted input. */
static void pipeReceivePayload(pipe_flow_t *flow, sbuf_t *payload)
{
    tunnel_t  *t    = flow->pair->wrapper;
    line_t    *line = pipeReceiver(flow);
    const bool up   = flow == &flow->pair->up;
    flow->parked_charge += pipeCharge(payload);
    pipeHoldIfBlocked(t, line, up);
    if (up)
        tunnelUpstreamPayload(t, line, payload);
    else
        tunnelDownstreamPayload(t, line, payload);
    pipeCheckConsumer(flow);
}

static void pipeFinishExpired(close_drain_t *finish)
{
    pipe_flow_t *flow = container_of(finish, pipe_flow_t, finish);
    pipe_pair_t *pair = flow->pair;
    tunnelFailLineWithCause(pair->wrapper, pipeReceiver(flow), kLineFailureCloseDeadline, 0);
}

static void pipeReceiveFinish(pipe_pair_t *pair, line_t *line, pipe_flow_t *flow)
{
    if (flow->finish_cause != kLineFailureNone)
        dispatchRecordFailure(line, pair->wrapper, flow->finish_cause, kLineFailureNoDirection, 0);
    // The detached reader discarded its replies. Its producer may
    // need to read ACKs before this direction can finish draining.
    pipeSyncSource(pipeOpposite(flow));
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
            return;
        }
        tunnelFailLine(pair->wrapper, line);
        return;
    }
    pipeReconcileLine(pair, line);
}

typedef struct
{
    pipe_flow_t        *flow;
    pipe_message_type_t type;
    sbuf_t             *payload;
} pipe_message_t;

static void pipeApplyMessage(void *userdata)
{
    const pipe_message_t *message = userdata;
    pipe_flow_t          *flow    = message->flow;
    pipe_pair_t *pair = flow->pair;
    tunnel_t             *t       = pair->wrapper;
    line_t               *line    = pipeReceiver(flow);
    switch (message->type)
    {
    case kPipeMessageInit:
        pipeSyncSource(&pair->down);
        tunnelNextUpstreamInit(t, line);
        pipeCheckConsumer(flow);
        break;
    case kPipeMessageEst:
        tunnelPrevDownstreamEst(t, line);
        break;
    case kPipeMessageFinish:
        pipeReceiveFinish(pair, line, flow);
        break;
    case kPipeMessagePayload:
        pipeReceivePayload(flow, message->payload);
        break;
    case kPipeMessageRecheck:
        pipeSyncSource(pipeOpposite(flow));
        break;
    }
}

/* The force-queued message owns the pair independently of the receiving
 * attachment. Register its creator before entering the first normal turn. */
static void pipeReceiveMessage(pipe_flow_t *flow, pipe_message_type_t type, sbuf_t *payload)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(flow);
    if (type == kPipeMessageInit)
        pipeEnsureCreator(pair, line);
    if (type == kPipeMessageRecheck)
        discard atomicExchangeExplicit(&pipeOpposite(flow)->recheck_posted, false, memory_order_acq_rel);

    // A credit wake (or the other reader leaving) can be the only
    // remaining event for a deferred sender. Ordinary root admission
    // has closed. Keep its final upload on a protected drain turn.
    if ((type == kPipeMessageRecheck || type == kPipeMessageFinish) && pipeSideAttached(pair, line) &&
        tunnelFinishIsDeferred(pair->wrapper, line))
    {
        if (! tunnelRequestTurn(pair->wrapper, line, flow == &pair->down, true))
            tunnelFailLineWithCause(pair->wrapper, line, kLineFailureDelivery, 0);
        pipePairUnref(pair);
        return;
    }
    pipe_message_t message = {flow, type, payload};
    if (! pipePrepareReceiver(pair, line) || ! tunnelRunRoot(pair->wrapper, line, pipeApplyMessage, &message))
        pipeDiscardPayload(flow, payload);
    pipePairUnref(pair);
}

#define PIPE_RECEIVER(name, type)                                                                                      \
    static void name(void *worker, void *arg1, void *arg2, void *arg3)                                                 \
    {                                                                                                                  \
        discard worker;                                                                                                \
        discard arg3;                                                                                                  \
        pipeReceiveMessage(arg1, type, arg2);                                                                          \
    }

PIPE_RECEIVER(pipeOnInit, kPipeMessageInit)
PIPE_RECEIVER(pipeOnEst, kPipeMessageEst)
PIPE_RECEIVER(pipeOnFinish, kPipeMessageFinish)
PIPE_RECEIVER(pipeOnPayload, kPipeMessagePayload)
PIPE_RECEIVER(pipeOnRecheck, kPipeMessageRecheck)

#undef PIPE_RECEIVER

static pipe_send_result_t pipePost(pipe_flow_t *flow, WorkerMessageCallback receive, sbuf_t *payload)
{
    pipePairRef(flow->pair);
    if (sendWorkerMessageForceQueueWithCleanup(
            lineGetWID(pipeReceiver(flow)), receive, cleanupQueuedPipeMessage, flow, payload, NULL) ==
        kWorkerMessageSubmitAccepted)
        return kPipeSendAdmitted;
    return kPipeSendRefused;
}

static pipe_send_result_t pipeSend(pipe_flow_t *flow, WorkerMessageCallback receive, sbuf_t *payload)
{
    if (pipeFailure(flow->pair) != kLineFailureNone)
    {
        pipeDiscardPayload(flow, payload);
        return kPipeSendAlreadyTerminal;
    }
    return pipePost(flow, receive, payload);
}

static pipe_pair_t *pipeLinePair(tunnel_t *t, line_t *line)
{
    pipetunnel_line_state_t *ls = lineGetState(line, t);
    return ls->pair;
}

/* Pressure changes and returned credit can share one wake. The sender
 * clears the flag before sampling both, so a racing update cannot be lost. */
static void pipeRequestRecheck(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    if (! pipeSideAttached(pair, pipeReceiver(pipeOpposite(flow))))
        return;
    if (atomicExchangeExplicit(&flow->recheck_posted, true, memory_order_acq_rel))
        return;
    const pipe_send_result_t result = pipeSend(pipeOpposite(flow), pipeOnRecheck, NULL);
    if (result != kPipeSendAdmitted)
    {
        pipeReconcileLine(pair, pipeReceiver(flow));
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
}

static void pipeReaderLeft(pipe_flow_t *flow)
{
    if (! atomicExchangeExplicit(&flow->reader_gone, true, memory_order_acq_rel))
        pipeRequestRecheck(flow);
}

/* A live pair owes the other worker the current permission even when
 * no data moves. Observe every insertion, including several messages in
 * one worker wake. A short wait behind Init can stay below both thresholds.
 * Once held, release only after the last handoff has settled. */
static void pipeCheckConsumer(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(flow);
    if (! pipePrepareReceiver(pair, line))
        return;
    const bool up      = flow == &pair->up;
    tunnel_t  *t       = pair->wrapper;
    const bool pending = pipeDeliveryPending(flow);
    if (closeDrainIsActive(&flow->finish) && ! pending)
    {
        pipeReconcileLine(pair, line);
        return;
    }
    if (pipeOpposite(flow)->waiting && tunnelOutputSealed(t, line, up))
    {
        // Finish can be waiting behind an upload with no window space.
        // Its peer may need to read an ACK to drain that very upload.
        pipeReaderLeft(flow);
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
    const bool held    = backlog || tunnelConsumerPaused(t, line, up);
    if (atomicLoadRelaxed(&flow->held) != held)
    {
        atomicStoreExplicit(&flow->held, held, memory_order_release);
        pipeRequestRecheck(flow);
    }
}

static void pipeProgress(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    const bool   up   = line == pair->owned_line;
    pipe_flow_t *flow = up ? &pair->up : &pair->down;
    if (tunnelFinishIsDeferred(t, line))
    {
        if (pipeFailure(pair) != kLineFailureNone)
            pipeReconcileLine(pair, line);
        else
            pipeSyncSource(pipeOpposite(flow));
        return;
    }
    if (closeDrainIsActive(&flow->finish) && ! closeDrainTimeRemaining(&flow->finish))
    {
        pipeFinishExpired(&flow->finish);
        return;
    }
    if (tunnelNotified(t, line, up, kNotifyWritable) && tunnelCanSend(t, line, up))
        tunnelReleaseInput(t, line, up);
    pipeCheckConsumer(flow);
}

static void pipetunnelDefaultUpstreamInit(tunnel_t *t, line_t *line)
{
    /* A companion starts at the wrapper, so only a local ingress can
     * deliver Init to the wrapper itself. */
    pipetunnel_line_state_t *ls = lineGetState(line, t);
    ls->pair                    = NULL;
    tunnelNextUpstreamInit(t, line);
}

static void pipeFinishPeer(pipe_pair_t *pair, line_t *line)
{
    const bool upstream = line == pair->borrowed_line;
    pipe_flow_t *flow     = upstream ? &pair->up : &pair->down;
    flow->finish_cause    = line->failure.cause;
    pipePairRef(pair);
    // The queued Finish wakes the peer even without a pressure change.
    atomicStoreExplicit(&pipeOpposite(flow)->reader_gone, true, memory_order_release);
    pipePairDetach(pair, line);
    const pipe_send_result_t result = pipeSend(flow, pipeOnFinish, NULL);
    pipePairUnref(pair);
    if (result == kPipeSendRefused)
        pipeEscalateRefusal();
}

static void pipeSourceFinish(tunnel_t *t, line_t *line)
{
    pipe_pair_t *pair = pipeLinePair(t, line);
    if (! pair)
        return;

    const bool   up   = line == pair->borrowed_line;
    pipe_flow_t *flow = up ? &pair->up : &pair->down;
    if (tunnelInputHasItem(t, line, up) && ! pipeReaderGone(flow))
    {
        // A delivered suffix, unlike a queued arrival, cannot hold Finish.
        // Keep only credit rechecks under the line's original deadline.
        tunnelDeferFinish(t, line);
        pipeReaderLeft(pipeOpposite(flow));
        return;
    }
    pipeFinishPeer(pair, line);
}

/* Only this worker increases the count. Between the check and fetch-add
 * other workers can only refund space. Never overwrite a racing refund. */
static bool pipeReserve(pipe_flow_t *flow, size_t charge)
{
    assert(charge <= kPipeWindow);
    if (charge > kPipeWindow - atomicLoadU32Relaxed(&flow->in_flight))
    {
        if (charge <= kPipeWindow - kPipeLowWater)
            return false;
        // A large record can still need space at low water. The zero add
        // orders this request with the final refund. Either we see that
        // space now or the refund sees our request and posts a wake.
        atomicStoreRelaxed(&flow->wake_on_empty, true);
        if (charge > kPipeWindow - atomicAddU32Explicit(&flow->in_flight, 0, memory_order_acq_rel))
            return false;
    }
    if (charge > kPipeWindow - kPipeLowWater)
        atomicStoreRelaxed(&flow->wake_on_empty, false);
    const uint32_t before = atomicAddU32Explicit(&flow->in_flight, (uint32_t) charge, memory_order_relaxed);
    assert(before + charge <= kPipeWindow);
#ifdef WW_PIPE_TUNNEL_TEST_SEAM
    pipeTunnelWindowChangedTestSeam(flow == &flow->pair->up, before, before + charge);
#endif
    flow->waiting = before + charge == kPipeWindow;
    return true;
}

/* Split on the producer. Once one piece waits, the rest of this arrival
 * (including migration replay) precedes every later delivery at this slot.
 * WW bounds the unsent cursor and owns it through cleanup. */
static pipe_send_result_t pipePostPayload(pipe_flow_t *flow, sbuf_t *payload)
{
    pipe_pair_t *pair   = flow->pair;
    line_t *source = pipeReceiver(pipeOpposite(flow));
    const bool   up     = flow == &pair->up;
    while (payload)
    {
        const bool terminal = pipeFailure(pair) != kLineFailureNone;
        if (terminal || pipeReaderGone(flow))
        {
            lineReuseBuffer(source, payload);
            return terminal ? kPipeSendAlreadyTerminal : kPipeSendAdmitted;
        }
        sbuf_t *piece = payload;
        if (pair->datagram)
            payload = NULL;
        else
            piece = tunnelTakeStreamPiece(source, &payload);

        const size_t       charge = pipeCharge(piece);
        pipe_send_result_t result;
        if (charge > kPipeWindow)
        {
            lineReuseBuffer(source, piece);
            result = kPipeSendCapacity;
        }
        else if (flow->waiting || ! pipeReserve(flow, charge))
        {
            flow->waiting = true;
            result = tunnelStagePipeInput(pair->wrapper, source, up, piece) ? kPipeSendAdmitted : kPipeSendCapacity;
        }
        else
            result = pipeSend(flow, pipeOnPayload, piece);

        if (result != kPipeSendAdmitted)
        {
            if (payload)
                lineReuseBuffer(source, payload);
            return result;
        }
    }
    return kPipeSendAdmitted;
}

static void pipeSendFailed(pipe_pair_t *pair, line_t *line, pipe_send_result_t result)
{
    if (result == kPipeSendCapacity)
        tunnelFailLineWithCause(pair->wrapper, line, kLineFailureCapacity, 0);
    else
        pipeReconcileLine(pair, line);
    if (result == kPipeSendRefused)
        pipeEscalateRefusal();
}

static void pipeApplySourceHold(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    line_t      *line = pipeReceiver(pipeOpposite(flow));
    const bool   up   = flow == &pair->up;
    if (flow->waiting)
    {
        if (tunnelOutputSealed(pair->wrapper, line, ! up))
            pipeReaderLeft(pipeOpposite(flow));
        tunnelHoldInput(pair->wrapper, line, up);
    }
    else if (! pipeReaderGone(flow) && atomicLoadExplicit(&flow->held, memory_order_acquire))
        tunnelHoldPressure(pair->wrapper, line, up);
    else
        tunnelReleaseInput(pair->wrapper, line, up);
}

/* On the producer worker, refill only after a low-water wake. Remote
 * pressure stops new production but cannot strand already accepted data. */
static void pipeSyncSource(pipe_flow_t *flow)
{
    pipe_pair_t *pair = flow->pair;
    tunnel_t    *t    = pair->wrapper;
    line_t      *line = pipeReceiver(pipeOpposite(flow));
    const bool   up   = flow == &pair->up;

    if (flow->waiting)
    {
        if (pipeReaderGone(flow))
        {
            flow->waiting = false;
            tunnelDiscardInput(t, line, up);
        }
        else if (atomicLoadU32Relaxed(&flow->in_flight) <= kPipeLowWater)
        {
            flow->waiting  = false;
            input_t *input = tunnelInput(t, line, up);
            while (! flow->waiting && inputHasItem(input))
            {
                if (! pipeReserve(flow, inputCharge(input) + tunnelQueuedEventSize()))
                {
                    flow->waiting = true;
                    break;
                }
                const pipe_send_result_t result = pipeSend(flow, pipeOnPayload, inputTake(input));
                if (result != kPipeSendAdmitted)
                {
                    pipeSendFailed(pair, line, result);
                    return;
                }
            }
        }
    }
    if (tunnelFinishIsDeferred(t, line))
    {
        if (! tunnelInputHasItem(t, line, up) || pipeReaderGone(flow))
        {
            pipeFinishPeer(pair, line);
            tunnelCompleteFinish(t, line);
        }
        return;
    }
    pipeApplySourceHold(flow);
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
        /* A queued post can outlive its message and the remote source. */
        const line_failure_t failure = pipeFailure(pair);
        if (failure != kLineFailureNone ||
            (closeDrainIsActive(&flow->finish) && ! closeDrainTimeRemaining(&flow->finish)))
        {
            tunnelFailLineWithCause(t, line, failure != kLineFailureNone ? failure : kLineFailureCloseDeadline, 0);
            return kInputReady;
        }
        const size_t length = inputLength(input);
        const size_t charge = inputCharge(input) + tunnelQueuedEventSize();
        inputForward(input);
        assert(flow->parked_charge >= charge);
        flow->parked_charge -= charge;
        if (pipeRefund(flow, charge) && ! line->aborting)
            pipeRequestRecheck(flow);
        const bool more    = tunnelReceiverPayloadPending(t, line, up);
        const bool yield   = more && length >= kTunnelPayloadHandoffBytes - flow->replay_bytes;
        flow->replay_bytes = more && ! yield ? flow->replay_bytes + length : 0;
        if (more)
            pipeHoldIfBlocked(t, line, up);
        if (yield)
            tunnelYieldInput(t, line, up);
        if (linePayloadParked(line, up))
            pipeCheckConsumer(flow);
        return yield ? kInputBlocked : kInputReady;
    }

    const pipe_send_result_t result = pipePostPayload(flow, inputTake(input));
    if (result != kPipeSendAdmitted)
        pipeSendFailed(pair, line, result);
    else if (flow->waiting || atomicLoadRelaxed(&flow->held))
        pipeApplySourceHold(flow);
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

    /* A saved prefix precedes later carrier deliveries already queued
     * at the wrapper. Keep this order across a full sender window. */
    pipePairRef(pair);
    const pipe_send_result_t result = pipePostPayload(&pair->up, payload);
    if (result != kPipeSendAdmitted)
    {
        /* A migrating child cannot retire its wrapper's slot. Reconcile
         * from the source-side wake, or at Stop if admission has closed. */
        if (result == kPipeSendCapacity)
            tunnelFailLineWithCause(child, line, kLineFailureCapacity, 0);
        else if (tunnelDispatchCanStartBatch(line))
            pipeReconcileLine(pair, line);
        else if (! line->aborting)
        {
            // Refused posts already published failure. Only the cleanup
            // hook can publish a local Abort and wake a parked companion.
            const bool requested = tunnelRequestTurn(wrapper, line, false, false);
            discard    requested; // Local close or worker Stop owns a denied turn.
        }
        if (result == kPipeSendRefused)
            pipeEscalateRefusal();
    }
    else if (pair->up.waiting || atomicLoadRelaxed(&pair->up.held))
        pipeApplySourceHold(&pair->up);
    // Our pair reference keeps both allocations through the association check.
    const bool can_continue = result == kPipeSendAdmitted && ! line->aborting && pipeLinePair(wrapper, line) == pair &&
                              atomicLoadExplicit(&pair->owned_attached, memory_order_acquire) &&
                              ! pipeReaderGone(&pair->up) && pipeFailure(pair) == kLineFailureNone;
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

    const pipe_send_result_t result = pipeSend(&pair->down, pipeOnEst, NULL);
    if (result != kPipeSendAdmitted)
    {
        pipeFail(pair, kLineFailureDelivery);
        pipeReconcileLine(pair, line);
        if (result == kPipeSendRefused)
        {
            pipeEscalateRefusal();
        }
    }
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
        pipeFail(pair, kLineFailureShutdown);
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
        pipeFail(pair, kLineFailureShutdown);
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

    pt->fnInitU            = &pipetunnelDefaultUpstreamInit;
    pt->fnPayloadU         = &pipetunnelDefaultUpstreamPayload;
    pt->fnPayloadD         = &pipetunnelDefaultDownstreamPayload;
    pt->fnEstD             = &pipetunnelDefaultDownstreamEst;
    pt->fnFinishU          = pipeSourceFinish;
    pt->fnFinishD          = pipeSourceFinish;
    pt->onLineCleanup      = &pipeCleanup;
    pt->onProtocolProgress = pipeProgress;
    pt->is_pipe_wrapper    = true;
    pt->onDescribe         = &pipetunnelDescribe;
    pt->onStart            = &pipetunnelDefaultOnStart;
    pt->onQuiesceRequest   = &pipetunnelDefaultOnQuiesceRequest;
    pt->onStop             = &pipetunnelDefaultOnStop;
    pt->onWorkerQuiesce    = &pipetunnelDefaultOnWorkerQuiesce;
    pt->onWorkerStop       = &pipetunnelDefaultOnWorkerStop;
    pt->onDestroy          = &pipetunnelDestroy;
    return pt;
}

void pipetunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard             context;
    pipetunnel_state_t *state = pipeTunnelState(t);
    if (UNLIKELY(state->pairs != NULL))
    {
        LOGF("PipeTunnel: destroyed while active pairs remain in registry");
        abortProgramNow(1);
    }
    mutexDestroy(&state->pairs_lock);
    tunnelOwnedChildDestroy(state->child);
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
    const pipe_pair_t *pair = pipeLinePair(wrapper, line);
    return pair && line == pair->owned_line;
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
           ! atomicLoadExplicit(&pair->down.reader_gone, memory_order_acquire) && pipeFailure(pair) == kLineFailureNone;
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
    atomic_init(&pair->failure, kLineFailureNone);
    atomic_init(&pair->up.wake_on_empty, false);
    atomic_init(&pair->down.wake_on_empty, false);
    atomic_init(&pair->up.reader_gone, false);
    atomic_init(&pair->down.reader_gone, false);
    atomic_init(&pair->up.in_flight, 0);
    atomic_init(&pair->down.in_flight, 0);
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
    pipetunnel_line_state_t *target = lineGetState(owned, parent);
    source->pair                    = pair;
    target->pair                    = pair;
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
