#pragma once

/* Owner-worker state shared by scheduling, queue accounting and delivery. */
#include "tunnel_dispatch.h"
#include "tunnel_input_internal.h"
#include "tunnel_progress.h"
#include "tunnel_route_internal.h"
#include "wloop_internal.h"

typedef enum
{
    kTransitionNone,
    kTransitionTransparent,
    kTransitionClose
} slot_transition_t;

/* During the handler or a deferred drain the protocol owns the next
 * step. Once it is done, only WW can advance the remaining handoff. */
typedef enum
{
    kSlotFinishNone,
    kSlotFinishActive,
    kSlotFinishCompleting
} slot_finish_t;

typedef struct tunnel_dispatch_frame_s
{
    struct tunnel_dispatch_frame_s *parent;
    line_t                         *line;
    tunnel_t                       *target;
    tunnel_flow_kind_t              kind;
    bool                            upstream, transparent, cleaning;
    bool     callback; // A protected progress hook or external completion has no incoming direction.
    bool     forwarding_pair; // Only while transferring this packet through its paired edge.
    bool     after_pair;      // Inline descendants must also avoid active ancestors.
    uint16_t notified[2];
    bool     complete_on_return;
    bool     opened[2], timed[2], yield_input;
    uint64_t time_us[2];  // Timestamp of the item currently being relayed.
    uint64_t delivery_ms; // Cached loop time at the original Payload submission.
    input_t  views[2];
} tunnel_dispatch_frame_t;

typedef struct tunnel_dispatch_entry_s
{
    struct list_node          order;   // Mixed receiver and direction order for the line.
    struct list_node          slot;    // All events at a normal receiver, for retirement.
    struct list_node          channel; // One input or the receiver's ordinary controls.
    line_t                   *line;
    tunnel_t                 *start, *sender;
    sbuf_t                   *payload;
    tunnel_payload_delivery_t delivery;
    buffer_budget_cost_t      cost;
    uint64_t                  sequence, time_us, delivery_ms;
    tunnel_flow_kind_t        kind;
    slot_transition_t         transition;
    line_failure_t            rejected_open; // Follows only this downstream Finish to its answering slot.
    bool                      upstream, packet_reply, release_line;
} tunnel_dispatch_entry_t;

/* An input orders Payloads and a possible final Finish. A gate can
 * remove the entire input from consideration without walking its queue. */
enum
{
    kInputHold     = 1U,
    kInputReplay   = 2U, // During startup, consumer pressure stops even a late upload.
    kInputCallback = 4U, // Only the handler result changes this gate.
    kInputAllGates = kInputHold | kInputReplay | kInputCallback
};

typedef enum
{
    kRetryNone,
    kRetryProducer,
    kRetryWriter
} retry_role_t;

typedef struct tunnel_input_s
{
    input_storage_t  delivered;
    struct list_head queued;
    size_t           pending, payloads, parked;
    retry_role_t     retry_role;
    bool             eligible; // The head Payload or Finish can compete for delivery.
    uint8_t          gates;
    bool             local_paused, consumer_paused;
    bool             resume_input, drainable;
    bool             require_control, startup_replay;
    bool             sealed;
    bool             finish, discard_payloads;

    bool             retry_drain, capacity_limited, wake_for_eof_watch;
    bool             release_pending, observed_pause;
    uint16_t         notify, drain_notify;
    size_t           max_pending;
    TunnelProgressFn released; // Optional completion of a managed input release.
} tunnel_input_t;

typedef struct line_dispatch_slot_s
{
    tunnel_input_t           input[2];
    struct list_head         pending;   // Both directions in submission order, including the transition.
    struct list_head         controls;  // Init and Est can pass a held input.
    struct list_node         ready;     // Linked in ready_receivers exactly while candidate is set.
    tunnel_dispatch_entry_t *candidate; // Earliest eligible event at this slot.
    tunnel_dispatch_entry_t *transition;
    struct list_head         drains;
    struct list_head         wakes;
    struct list_node         progress;
    struct list_node         action;
    tunnel_t                *target; // Owner for queued work and callbacks. NULL until first use.
    uint64_t                 finish_time_ms;
    slot_finish_t            finish;

    tunnel_open_failure_role_t open_role;
    line_failure_t             rejected_open; // Pending endpoint action or the Finish currently being handled.

    uint8_t                  next_turn;
    bool                     init_held, hold_uploads, finish_upstream, local_eof;
    bool                     observed_finish, cancel_drain, cleaning, close;
} line_dispatch_slot_t;

static inline bool queueHasEntries(const struct list_head *queue)
{
    return queue->next != NULL && ! list_empty(queue);
}

static inline struct list_head *queueHead(struct list_head *queue)
{
    if (queue->next == NULL)
        list_init(queue);
    return queue;
}

/* A node with no membership starts and ends zeroed. */
static inline void dispatchUnlink(struct list_node *node)
{
    if (node->next != NULL)
    {
        list_del(node);
        *node = (struct list_node) {0};
    }
}

static inline size_t lineDispatchSlotOffset(uint16_t slot_count)
{
    return ALIGN2(lineSlotMetadataEnd(slot_count), _Alignof(line_dispatch_slot_t));
}

static inline line_dispatch_slot_t *dispatchSlot(line_t *line, const tunnel_t *t)
{
    assert(t->chain_index < line->slot_count);
    line_dispatch_slot_t *slots = (void *) ((uint8_t *) line + lineDispatchSlotOffset(line->slot_count));
    return &slots[t->chain_index];
}

/* A queued Init can bind a fresh receiver before it joins the line.
 * Queries and immediate handoffs leave an unused slot untouched. */
static inline line_dispatch_slot_t *bindDispatchSlot(line_t *line, tunnel_t *t)
{
    line_dispatch_slot_t *slot = dispatchSlot(line, t);
    assert(! slot->target || slot->target == t);
    slot->target = t;
    return slot;
}

static inline tunnel_input_t *slotInput(line_t *line, const tunnel_t *t, bool upstream)
{
    return &dispatchSlot(line, t)->input[upstream];
}

/* During service the line is off the worker queue but may still have work. */
static inline bool lineHasRunnableEvents(const line_t *line)
{
    if (line->is_packet_line)
        return queueHasEntries(&line->events);
    return queueHasEntries(&line->ready_receivers) || queueHasEntries(&line->actions);
}

static inline bool slotHasEligibleInput(const line_dispatch_slot_t *slot)
{
    return slot->input[0].eligible || slot->input[1].eligible;
}

static inline bool inputHeld(const tunnel_input_t *input)
{
    return input->gates != 0;
}

static inline bool inputDrainable(const tunnel_input_t *input)
{
    return input->drainable || (input->gates & kInputCallback);
}

/* Owner only. The loop can close admission before dispatcher quiescence.
 * A pending stop request leaves the current turn admitted. */
static inline bool dispatchAdmitsNormal(const worker_t *worker)
{
    return worker->dispatch.phase == kDispatchRunning && ! wloopIsQuiescing(worker->loop);
}

worker_t *dispatchWorker(const line_t *line);
void      dispatchSchedule(worker_t *worker, line_t *line);
void      dispatchRequestBoundary(worker_t *worker);

/* Only this normal slot's current callback, excluding cleanup and ancestors. */
static inline tunnel_dispatch_frame_t *currentFrame(const tunnel_t *self, const line_t *line)
{
    tunnel_dispatch_frame_t *frame = dispatchWorker(line)->dispatch.active;
    if (! frame || frame->line != line || frame->target != self || frame->cleaning || line->is_packet_line)
        return NULL;
    return frame;
}

void dispatchAbort(line_t *line, tunnel_t *source, line_failure_t cause, line_failure_direction_t direction, int error);
void dispatchCountFailure(worker_t *worker, const line_t *line);
void dispatchReportFailures(worker_t *worker);
void dispatchReportPacketQueues(const worker_t *worker);

static inline void dispatchFailInput(line_t *line, tunnel_t *source, bool up, line_failure_t cause)
{
    dispatchAbort(line, source, cause, up ? kLineFailureUpload : kLineFailureDownload, 0);
}

void                     resetDispatchSlot(line_dispatch_slot_t *slot);
void                     resetIdlePacketSlot(line_t *line, line_dispatch_slot_t *slot);
void                     dispatchScheduleAction(line_t *line, line_dispatch_slot_t *slot);
void                     dispatchUpdateInput(line_t *line, tunnel_t *t, bool upstream);
void                     dispatchNotify(line_t *line, bool upstream);
void                     dispatchSetInputGate(line_t *line, tunnel_t *t, bool upstream, uint8_t mask, bool block);
tunnel_dispatch_entry_t *dispatchFirstEvent(line_t *line);
tunnel_dispatch_entry_t *dispatchEnqueue(const tunnel_dispatch_entry_t *event);
void                     dispatchUnlinkEvent(tunnel_dispatch_entry_t *entry, bool transfer);
void                     dispatchReleaseBindings(line_t *line);

typedef enum
{
    kRevokeAll,
    kRevokeOrdinary,
    kRevokeDrains
} progress_revocation_t;

void dispatchWakeProgress(line_t *line);
void dispatchUpdateProducerLimits(line_t *line, bool upstream);
void dispatchRunProgress(tunnel_dispatch_t *dispatch);
void dispatchCancelProgress(tunnel_dispatch_t *dispatch);
void dispatchRevokeSlot(line_t *line, line_dispatch_slot_t *slot, progress_revocation_t mode);
void dispatchCancelWakes(line_dispatch_slot_t *slot, progress_revocation_t mode);
void dispatchRunCallback(line_t *line, tunnel_t *self, TunnelCallbackFn run, void *userdata);

void dispatchRefreshProgress(line_t *line, line_dispatch_slot_t *slot);
bool dispatchMayRun(line_t *line, tunnel_t *owner, bool drain);
bool dispatchProducerHeld(const line_t *line, bool upstream, bool resuming);
void dispatchReleaseInput(tunnel_t *t, line_t *line, bool up);
void dispatchFlowAttach(line_t *line, tunnel_t *receiver, tunnel_t *predecessor);
void dispatchFlowSealed(line_t *line, line_dispatch_slot_t *slot, bool upstream);
void dispatchFlowRetire(line_t *line, line_dispatch_slot_t *slot, bool transparent);

/* Reservations follow a direction across budget transfers. Only the owner
 * of the failed operation decides whether refusal is terminal. */
bool dispatchInputAcquire(line_t *line, bool up, buffer_budget_cost_t cost);
void dispatchInputRelease(line_t *line, bool up, buffer_budget_cost_t cost);
void dispatchInputTime(input_t *view, uint64_t time_us);
void dispatchResumeInput(tunnel_dispatch_frame_t *frame, bool up);
void dispatchApplyInputResult(tunnel_t *self, line_t *line, bool up, input_result_t result);
