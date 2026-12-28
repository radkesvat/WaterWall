#pragma once

#include "line_types.h"
#include "shiftbuffer.h"

enum
{
    // Stream producers leave space for framing. Datagram boundaries are indivisible.
    kTunnelPayloadHandoffBytes = 1U << 20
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

/* Optional delivery obligation. The descriptor is copied. Its context
 * transfers on every outcome and must survive until settle on this worker.
 * commit runs immediately before eligible entry and cannot call out.
 * settle runs once, after return or on cancellation, with the line
 * allocation still held. A queued delivery can outlive either protocol slot. */
typedef struct
{
    void *context;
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

typedef enum
{
    kPayloadReady,
    kPayloadBlocked,
    kPayloadImpossible
} tunnel_readiness_t;

typedef struct
{
    size_t   charge, slots;
    unsigned reason;
} tunnel_payload_plan_t;

/* Optional per-input admission. check borrows the head without effects.
 * prepare may reserve local space, with no callouts. park registers a
 * retry after WW has retained the original record. cancel gives up a
 * parked or prepared turn without entry. On entry the handler owns it. */
typedef struct
{
    tunnel_readiness_t (*check)(tunnel_t *, line_t *, const sbuf_t *, tunnel_payload_plan_t *);
    tunnel_readiness_t (*prepare)(tunnel_t *, line_t *, const sbuf_t *, tunnel_payload_plan_t *);
    void (*park)(tunnel_t *, line_t *, const tunnel_payload_plan_t *);
    void (*cancel)(tunnel_t *, line_t *);
    void (*impossible)(tunnel_t *, line_t *, const tunnel_payload_plan_t *);
} tunnel_payload_admission_t;

void tunnelWakePayload(tunnel_t *self, line_t *line, bool upstream);
/* Pure readiness check for a shared writer's output on its owner worker.
 * The owner checks tunnelCanSend again before acting to enforce expiry. */
bool tunnelOutputOpen(tunnel_t *self, line_t *line, bool upstream);
/* Cancel queued input only where the protocol permits discarding whole
 * items or that return path is obsolete. Required stream loss uses Abort. */
void tunnelDiscardInput(tunnel_t *self, line_t *line, bool upstream);

/* Owner-worker accounting. Transfer only queued Payload in this direction,
 * including its record and any route snapshot. WW controls always use
 * the shared line reserve. NULL restores the default Payload binding.
 * The ceiling is inclusive,
 * zero means zero, and external budgets must outlive the binding. */
WW_MUST_USE bool     lineTryRebindBudget(tunnel_t *self, line_t *line, bool upstream, buffer_budget_t *destination,
                                         size_t ceiling);
buffer_budget_cost_t lineQueuedCost(const line_t *line, bool upstream);
size_t               lineQueuedPayloadCount(const line_t *line, bool upstream);
bool                 linePayloadParked(const line_t *line, bool upstream);
uint64_t             linePayloadAttempts(const line_t *line, bool upstream);
size_t               tunnelQueuedEventSize(void);
/* Record and any routing snapshot, excluding the buffer itself. */
size_t tunnelPayloadRecordCharge(tunnel_t *receiver, line_t *line, bool upstream);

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
 * space or supersedes admission of the actual buffer. */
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

/* Cached monotonic arrival time of queued input, including same-direction
 * inline relays. Direct input uses the current owner loop's cached time. */
uint64_t tunnelPayloadTimeMS(tunnel_t *self, line_t *line);

/* Keep endpoints for later input queued at this slot in the current flow
 * direction, even when a later hop selects a stream carrier. The optional
 * selector folds the live transport choice into the queued route at delivery.
 * It may not call out or use retired slot state. */
typedef void (*TunnelRouteReconcile)(routing_context_t *queued, const routing_context_t *live);
void tunnelSnapshotPayloadRoute(tunnel_t *self, line_t *line, TunnelRouteReconcile reconcile);
