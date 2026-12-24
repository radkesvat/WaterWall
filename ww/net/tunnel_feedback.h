#pragma once

/* Owner-worker readiness and feedback services for in-tree producers.
 * These queries never submit work or grant permission to use a slot. */
#include "line_types.h"

/* Only entries in this line's worker FIFO count as runnable. Input held
 * at a blocked receiver waits separately. CanStartBatch also
 * requires a live line, open dispatch and no active traversal or FIFO drive.
 * The producer still checks its own slot, resources and pressure. */
bool tunnelDispatchHasRunnableEntries(const line_t *line);
bool tunnelDispatchCanStartBatch(const line_t *line);

/* A released FIFO still holds independent writers. A received Finish can
 * append fitting final bytes behind ready work until the receiver reblocks. */
bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream);

/* Pending includes empty buffers. The receiver query covers only the
 * input parked at that receiver. */
bool tunnelPayloadPending(const line_t *line, bool upstream);
bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream);

/* Runnable work in either direction or a queued payload in the selected
 * direction, including one parked outside the worker FIFO. */
static inline bool tunnelDeliveryPending(const line_t *line, bool upstream)
{
    return tunnelDispatchHasRunnableEntries(line) || tunnelPayloadPending(line, upstream);
}

/* Check the same backlog that tunnelAfterLinkedPayload waits for. Include
 * only runnable work on the source, as its parked input can depend on this
 * producer. A reader without a destination checks source feedback alone. */
static inline bool tunnelLinkedDeliveryPending(const line_t *source, const line_t *destination, bool upstream)
{
    return tunnelDispatchHasRunnableEntries(source) ||
           (destination != NULL && tunnelDeliveryPending(destination, upstream));
}

typedef void (*TunnelFeedbackFn)(void *userdata);

/* All waits include runnable feedback. Public runnable-only decisions
 * are ordered on the primary line. Delivery waits run independently. */
typedef enum
{
    kFeedbackRunnable,
    kFeedbackPayload,
    kFeedbackPayloadOrRefusal,
    kFeedbackReceiverPayload,
    kFeedbackNeighborGate
} tunnel_feedback_kind_t;

/* Zero-initialize in stable owner storage. Cancel before clearing or moving
 * it. The worker holds each allocation. Recheck slot and association on
 * entry. The record is idle during run. A direct registration outside a
 * callback can run before returning. Identical pending requests coalesce.
 * Quiescence unlinks without calling run. The owner still owes cleanup. */
typedef struct tunnel_feedback_wait_s
{
    struct list_node       node; // In later_decisions, feedback_waiters or feedback_ready.
    line_t                *line, *companion;
    tunnel_t              *receiver;
    TunnelFeedbackFn       run;
    void                  *userdata;
    tunnel_feedback_kind_t kind;
    bool                   upstream;
    bool                   first_decision; // Only this wait can advance the primary line's ordered decisions.
} tunnel_feedback_wait_t;

/* Ordered decisions wait for the current root and runnable feedback on
 * both lines. Only the primary line orders the decisions themselves. */
WW_MUST_USE bool tunnelAfterLinkedFeedback(line_t *line, line_t *companion, tunnel_feedback_wait_t *item,
                                           TunnelFeedbackFn run, void *userdata);

WW_MUST_USE static inline bool tunnelAfterFeedback(line_t *line, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                                   void *userdata)
{
    return tunnelAfterLinkedFeedback(line, NULL, item, run, userdata);
}

/* Delivery waits are independent of ordered decisions so a blocked sender
 * cannot delay its release. Wait for all handoffs in this direction plus
 * runnable feedback on the line. */
WW_MUST_USE bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                    void *userdata);

/* The same wait for a closing producer. It also ends once a receiver refuses
 * the Payload, because a close cannot depend on a future Resume. */
WW_MUST_USE bool tunnelAfterPayloadOrRefusal(line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                             TunnelFeedbackFn run, void *userdata);

/* Resume after the destination handoff and both lines' feedback.
 * With no destination, register an ordered source decision with
 * tunnelAfterFeedback instead. */
WW_MUST_USE bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream,
                                          tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata);

/* Wait for this receiver's parked input and the line's runnable feedback.
 * Other receivers on the line may need this decision to release them. */
WW_MUST_USE bool tunnelAfterReceiverPayload(tunnel_t *self, line_t *line, bool upstream, tunnel_feedback_wait_t *item,
                                            TunnelFeedbackFn run, void *userdata);

/* Wait for the selected neighbor's input gate to open and drain, plus
 * runnable work on the line. An empty gate can open without new input. */
WW_MUST_USE bool tunnelAfterNeighborGateClears(tunnel_t *self, line_t *line, bool upstream,
                                               tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata);

void tunnelCancelFeedback(tunnel_feedback_wait_t *item);

static inline bool tunnelFeedbackPending(const tunnel_feedback_wait_t *item)
{
    return item->line != NULL;
}
