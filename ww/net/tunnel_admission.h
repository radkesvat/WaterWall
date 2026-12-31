#pragma once

#include "line_types.h"
#include "shiftbuffer.h"

enum
{
    // Bound a new stream handoff independently of the line budget. Only
    // prepends in reserved headroom can accompany a full body. A small
    // suffix can retain much more storage than its length suggests.
    kTunnelPayloadHandoffBytes = 1U << 20,
    kTunnelStreamHandoffCharge = 2U << 20
};

/* Use checked submission for accounting or completion. Ordinary forwarding
 * uses the directional helpers in tunnel.h. */
typedef enum
{
    kTunnelPayloadRefused,
    kTunnelPayloadInline,
    kTunnelPayloadQueued
} tunnel_payload_result_t;

typedef enum
{
    kDeliveryAccept,
    kDeliveryDrop,    // The protocol explicitly permits losing this item.
    kDeliveryFailLine // Required stream delivery failed. Abort before settlement.
} delivery_result_t;

/* The descriptor is copied. For a per-delivery value set context_size to
 * sizeof the value. Keep it valid through the call. Only a queued handoff
 * needs a copy, which WW charges and frees after settlement. Pointers inside
 * the value still need their own lifetime. With zero size the callbacks use
 * the same shared context on every path. Keep it alive until settlement.
 *
 * commit runs immediately before handler entry and cannot call out.
 * A blocked result still counts as delivery. Resuming the same input
 * never repeats commit or settlement.
 * settle runs once, after return or on cancellation, with the line
 * allocation still held. A queued delivery can outlive either protocol slot. */
typedef struct
{
    void *context;
    size_t context_size;
    delivery_result_t (*commit)(void *context);
    void (*settle)(void *context, bool delivered);
} tunnel_payload_delivery_t;

/* Submit to the selected neighbor on a normal line. Takes the buffer on
 * every result. An optional sticky marker is set before inline entry or
 * after enqueue, never retained or reset. Neither success proves receipt
 * on the wire or completion of queued reactions. A direct call outside a
 * callback can return after the line has closed. */
tunnel_payload_result_t tunnelSubmitPayload(tunnel_t *self, line_t *line, bool upstream, sbuf_t *payload,
                                            bool *admitted, const tunnel_payload_delivery_t *delivery);

/* Pure readiness check for a shared writer's output on its owner worker.
 * The owner checks tunnelCanSend again before acting to enforce expiry. */
bool tunnelOutputOpen(tunnel_t *self, line_t *line, bool upstream);
/* Cancel queued and delivered input when the protocol permits discarding
 * whole items or that return path is obsolete. A borrowed view stays valid
 * until return. Cancel separate writer retries when their work ends.
 * Required stream loss uses Abort. */
void tunnelDiscardInput(tunnel_t *self, line_t *line, bool upstream);

/* Owner-worker accounting. Transfer all data in this direction, including
 * delivered input, reservations and queued event records. WW controls always use
 * the shared line reserve. NULL restores the default Payload binding.
 * The ceiling is inclusive,
 * zero means zero, and external budgets must outlive the binding. */
WW_MUST_USE bool     lineTryRebindBudget(tunnel_t *self, line_t *line, bool upstream, buffer_budget_t *destination,
                                         size_t ceiling);
buffer_budget_cost_t lineInputCost(const line_t *line, bool upstream);
/* Undelivered work plus retained writers with an independent wake. Use this
 * for pressure thresholds. A hard limit always applies to lineInputCost(). */
buffer_budget_cost_t lineDrainableCost(const line_t *line, bool upstream);
/* Undelivered work only. A partial input prefix cannot hold up its producer. */
buffer_budget_cost_t lineQueuedCost(const line_t *line, bool upstream);
size_t               lineQueuedPayloadCount(const line_t *line, bool upstream);
bool                 linePayloadParked(const line_t *line, bool upstream);
uint64_t             linePayloadAttempts(const line_t *line, bool upstream);
size_t               tunnelQueuedEventSize(void);

/* A stable observer can outlive its protocol slot. update accounts for
 * Payload charge and parking without calling out. Refusal aborts this
 * line. It cannot refuse release. changed may request a turn on
 * queue, gate and lifecycle changes. For an obligation that depends on
 * the consumer level alone use tunnelNotifyPressure.
 * release relinquishes the binding at final retirement. */
typedef struct tunnel_budget_observer_s
{
    void *context;
    bool (*update)(void *context, size_t new_charge, bool parked);
    void (*changed)(void *context);
    void (*release)(void *context);
} tunnel_budget_observer_t;

void lineObserveBudget(tunnel_t *self, line_t *line, bool upstream, const tunnel_budget_observer_t *observer);

/* Pace new production at half the direction's effective storage allowance.
 * The matching Producer continuation wakes at a quarter. Never stop the
 * forwarding or drain that releases these bytes. Neither check reserves
 * space or replaces the budget check on the actual buffer. */
bool tunnelProducerShouldYield(const line_t *line, bool upstream);

/* Bound the work a coalesced reader hands to a different normal line.
 * Also yield at 1 MiB of waiting data, independent of allocation size. */
bool tunnelPayloadShouldYield(const line_t *line, bool upstream);

/* Count queued packets, including empty and parked ones. A caller must
 * also bound its own inline work, which uses no queue space. */
static inline bool tunnelPayloadBatchShouldYield(const line_t *line, bool upstream, size_t max_pending)
{
    return tunnelPayloadShouldYield(line, upstream) || lineQueuedPayloadCount(line, upstream) >= max_pending;
}

/* Cached monotonic loop time at submission of the current delivery,
 * including same-direction inline relays. Use inputTimeUS for per-item timing. */
uint64_t tunnelPayloadTimeMS(tunnel_t *self, line_t *line);
