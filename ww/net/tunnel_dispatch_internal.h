#pragma once

/* Owner-worker state shared by scheduling, queue accounting and delivery. */
#include "tunnel_dispatch.h"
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
    bool                            upstream, transparent, cleaning, snapshot;
    bool                            callback; // A protected decision or external completion has no incoming direction.
    bool                            finishing, deferred, complete_on_return, withdrawing;
    TunnelRouteReconcile            reconcile;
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
    uint64_t                  sequence, time_ms;
    tunnel_flow_kind_t        kind;
    slot_transition_t         transition;
    bool                      upstream, packet_reply, has_route, capacity_wait, release_line;
    TunnelRouteReconcile      reconcile;
    routing_context_t         route[];
} tunnel_dispatch_entry_t;

/* An input orders Payloads and a possible final Finish. A gate can
 * remove the entire input from consideration without walking its queue. */
typedef struct tunnel_input_s
{
    struct list_head queued;
    size_t           pending, payloads, pressure;
    size_t           runnable, parked;
    bool             blocked, capacity, paused, sealed, withdraw;
    bool             finish, discard_payloads;
} tunnel_input_t;

typedef struct line_slot_extra_s
{
    tunnel_input_t           input[2];
    struct list_head         pending;   // Both directions in submission order, including the transition.
    struct list_head         controls;  // Init, Est, Pause and Resume can pass a held input.
    struct list_node         ready;     // Linked in ready_receivers exactly while candidate is set.
    tunnel_dispatch_entry_t *candidate; // Earliest eligible event at this slot.
    tunnel_dispatch_entry_t *transition;
    struct list_head         decisions, drains;
    struct list_node         action;
    tunnel_t                *target;
    uint64_t                 finish_time_ms;
    slot_finish_t            finish;
    bool                     init_held, hold_uploads, finish_upstream, local_eof;
    bool                     observed_finish, cancel_drain, cleaning, close;
} line_slot_extra_t;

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

static inline line_slot_extra_t **slotExtraAddress(line_t *line, const tunnel_t *t)
{
    assert(t->chain_index < line->slot_count);
    line_slot_extra_t **slots = (void *) ((uint8_t *) line + lineSlotExtraOffset(line->slot_count));
    return &slots[t->chain_index];
}

static inline line_slot_extra_t *slotExtra(line_t *line, const tunnel_t *t)
{
    return *slotExtraAddress(line, t);
}

static inline tunnel_input_t *slotInput(line_t *line, const tunnel_t *t, bool upstream)
{
    line_slot_extra_t *extra = slotExtra(line, t);
    return extra ? &extra->input[upstream] : NULL;
}

static inline bool dispatchIsPressure(tunnel_flow_kind_t kind)
{
    return kind == kTunnelFlowPause || kind == kTunnelFlowResume;
}

static inline bool inputHeld(const tunnel_input_t *input)
{
    return input != NULL && (input->blocked || input->capacity);
}

worker_t *dispatchWorker(const line_t *line);
void      dispatchSchedule(worker_t *worker, line_t *line);
void      dispatchAbort(line_t *line);
void      dispatchRefuseInput(line_t *line, tunnel_t *at, bool upstream, size_t charge, const char *reason);
void      dispatchRequestBoundary(worker_t *worker);

line_slot_extra_t       *ensureSlotExtra(line_t *line, tunnel_t *t);
void                     releaseSlotExtra(line_t *line, tunnel_t *t);
void                     dispatchScheduleAction(line_t *line, line_slot_extra_t *extra);
void                     dispatchUpdateInput(line_t *line, tunnel_t *t, bool upstream);
void                     dispatchNotify(line_t *line, bool upstream);
void                     dispatchSetBlocked(line_t *line, tunnel_t *t, bool upstream, bool block);
tunnel_dispatch_entry_t *dispatchFirstEvent(line_t *line);
tunnel_dispatch_entry_t *dispatchEnqueue(const tunnel_dispatch_entry_t *event, bool snapshot);
void                     dispatchUnlinkEvent(tunnel_dispatch_entry_t *entry);
void                     dispatchReleaseBindings(line_t *line);

void dispatchWakeDecisions(line_t *line);

void dispatchLogRefusedInput(const line_t *line, const tunnel_t *at, bool upstream, size_t charge, const char *reason);
void dispatchLogCloseTimeout(const line_t *line);
void dispatchRunDecision(tunnel_dispatch_t *dispatch);
void dispatchCancelDecisions(tunnel_dispatch_t *dispatch);
void dispatchRevokeSlot(line_slot_extra_t *extra, bool keep_drains);
void dispatchRunCallback(line_t *line, tunnel_t *self, TunnelFeedbackFn run, void *userdata);
