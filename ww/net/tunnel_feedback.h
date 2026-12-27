#pragma once

/* Owner-worker readiness and feedback services for in-tree producers.
 * These queries never submit work or grant permission to use a slot. */
#include "line_types.h"

/* Only eligible events and close actions count as runnable. CanStartBatch also
 * requires a live line, open dispatch and no active flow traversal.
 * A scoped decision or retained callback can start a batch on its own line.
 * The producer still checks its own slot, resources and pressure. */
bool tunnelDispatchHasRunnableEntries(const line_t *line);
bool tunnelDispatchCanStartBatch(const line_t *line);

/* Check gates and waiting handoffs through transparent relays up to the
 * first consumer. PressurePending checks reactions on the selected path. */
bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream);
bool tunnelPressurePending(tunnel_t *self, line_t *line, bool upstream);

/* Pending includes all queued Payloads, even runnable and empty buffers. */
bool tunnelPayloadPending(const line_t *line, bool upstream);
bool tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream);

/* Runnable work in either direction or a queued payload in the selected
 * direction, including one parked behind a closed gate. */
static inline bool tunnelDeliveryPending(const line_t *line, bool upstream)
{
    return tunnelDispatchHasRunnableEntries(line) || tunnelPayloadPending(line, upstream);
}

/* Include only runnable work on the source. Its parked input can depend
 * on the very handoff that this producer is completing. */
static inline bool tunnelLinkedDeliveryPending(const line_t *source, const line_t *destination, bool upstream)
{
    return tunnelDispatchHasRunnableEntries(source) || tunnelDeliveryPending(destination, upstream);
}

typedef void (*TunnelFeedbackFn)(void *userdata);

/* Each continuation waits only for its own condition. Ready asks for an
 * independent turn. Init protects a concrete dependency on queued setup.
 * Producer, Pressure, Writable and reader checks use the outgoing DATA
 * direction. An input check uses the direction at entry. */
typedef enum
{
    kTunnelDecisionReady,
    kTunnelDecisionInputDrained,
    kTunnelDecisionPressure,
    kTunnelDecisionWritable,
    kTunnelDecisionInit,
    kTunnelDecisionProducer,
    kTunnelDecisionDelivery,
    kTunnelDecisionOutputSealed,    // This slot's own edge has closed.
    kTunnelDecisionStreamReaderGone, // A stream relay can still be attached after its reader leaves.
    kTunnelDecisionDeliveryOrParked  // Observe a gate before waiting for delivery to finish.
} tunnel_decision_kind_t;

/* Zero-initialize in stable owner storage. Cancel before clearing or moving
 * it. The worker holds each allocation. Recheck slot and association on
 * entry. The record is idle during run. A direct registration outside a
 * callback can run before returning. Identical pending requests coalesce.
 * Quiescence unlinks without calling run. The owner still owes cleanup. */
typedef struct tunnel_feedback_wait_s
{
    struct list_node       node; // Parked on one dependency or ready on the owner worker.
    struct list_node       inventory;
    struct list_node       owner_link;
    line_t                *line, *companion;
    tunnel_t              *receiver;
    TunnelFeedbackFn       run;
    void                  *userdata;
    tunnel_decision_kind_t kind;
    bool                   upstream;
    bool                   drain;
    size_t                 max_pending; // Directional record limit for a producer feeding another line.
} tunnel_feedback_wait_t;

/* Specify drain only for this exact close operation's continuations.
 * The owner slot and deadline are checked anew at callback entry. */
WW_MUST_USE bool tunnelDecide(tunnel_t *self, line_t *line, bool upstream, tunnel_decision_kind_t kind, bool drain,
                              tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata);

/* A one-shot external wake, registered on the owner worker. Cancel
 * before releasing token storage. A late source needs an independent
 * lifetime through notification, including when WW has revoked entry. */
typedef struct tunnel_drain_s
{
    struct list_node node;
    line_t          *line;
    tunnel_t        *owner;
} tunnel_drain_t;

WW_MUST_USE bool tunnelRetainDrain(tunnel_t *self, line_t *line, tunnel_drain_t *token);
bool             tunnelRunDrain(tunnel_drain_t *token, TunnelFeedbackFn run, void *userdata);
void             tunnelCancelDrain(tunnel_drain_t *token);

/* A fresh owner-worker turn outside any slot, e.g. for a multi-line pump.
 * The caller owns cancellation. This does not wait for queued events. */
WW_MUST_USE bool tunnelContinue(line_t *line, tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata);

/* Resume a scoped parser when its destination is below the batch limits
 * and at or below low water. Recheck the association before using it. */
WW_MUST_USE bool tunnelContinueProducer(tunnel_t *owner, line_t *source, line_t *target, bool upstream,
                                        size_t max_pending, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                        void *userdata);

/* For a delivery obligation, wait for all handoffs in this direction
 * plus runnable reactions on the line. */
WW_MUST_USE bool tunnelAfterPayload(line_t *line, bool upstream, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                    void *userdata);

/* Resume after the destination handoff and both lines' reactions. */
WW_MUST_USE bool tunnelAfterLinkedPayload(line_t *source, line_t *destination, bool upstream,
                                          tunnel_feedback_wait_t *item, TunnelFeedbackFn run, void *userdata);

/* Tie a surviving input cursor to its source slot while a different
 * line drains. A slot in deferred Finish needs an explicit drain wake.
 * The owner revalidates the association and destination on entry. */
WW_MUST_USE bool tunnelAfterLinkedPayloadFor(tunnel_t *owner, line_t *source, line_t *destination, bool upstream,
                                             bool drain, tunnel_feedback_wait_t *item, TunnelFeedbackFn run,
                                             void *userdata);

void tunnelCancelFeedback(tunnel_feedback_wait_t *item);

static inline bool tunnelFeedbackPending(const tunnel_feedback_wait_t *item)
{
    return item->line != NULL;
}
