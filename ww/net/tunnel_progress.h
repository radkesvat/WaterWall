#pragma once

/* Specific one-shot protocol notifications. Ordinary producers and writers
 * use tunnel_flow.h instead. The owner worker runs one protected
 * onProtocolProgress callback for the slot's currently eligible flags.
 * Recheck the protocol state, association and other lines on entry. */
#include "tunnel_wake.h"

/* Only eligible events and close actions count as runnable. CanStartBatch also
 * requires a live line, open dispatch and no active flow traversal.
 * A progress callback or retained callback can start a batch on its own line.
 * The producer still checks its own slot, resources and pressure. */
bool tunnelDispatchHasRunnableEntries(const line_t *line);
bool tunnelDispatchCanStartBatch(const line_t *line);

/* Check gates and waiting handoffs through transparent relays up to the
 * first consumer. During this slot's normal Finish handler, ready handoffs
 * can precede its final output. A sealed edge ends the check, even while the old
 * receiver drains admitted bytes. A clear result does not grant a send. */
bool tunnelNeighborPayloadBlocked(tunnel_t *self, line_t *line, bool upstream);
/* Pending includes all queued Payloads, even runnable and empty buffers. */
bool   tunnelPayloadPending(const line_t *line, bool upstream);
size_t tunnelReceiverPayloadCount(tunnel_t *self, line_t *line, bool upstream);
bool   tunnelReceiverPayloadPending(tunnel_t *self, line_t *line, bool upstream);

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

/* Read with tunnelNotified during onProtocolProgress. Each flag is
 * cleared before entry and may be requested again from the hook.
 * Flags are scoped to this slot and DATA direction. Drain is reserved
 * for required close work. A request outside a protected callback can
 * run before returning. Cancellation and retirement never call the hook. */
enum
{
    kNotifyTurn             = 1U << 0,
    kNotifyInit             = 1U << 1,
    kNotifyDelivery         = 1U << 2,
    kNotifyDeliveryOrParked = 1U << 3,
    kNotifyPressure         = 1U << 4,
    kNotifyGateOpen         = 1U << 5,
    kNotifyWritable         = 1U << 6,
    kNotifyOutputSealed     = 1U << 7,
    kNotifyReaderGone       = 1U << 8,
    kNotifyCapacity         = 1U << 9,
    kNotifyIdle             = 1U << 10,
};

bool tunnelNotified(tunnel_t *self, line_t *line, bool upstream, unsigned flags);
bool tunnelNotifyPending(tunnel_t *self, line_t *line, bool upstream, unsigned flags);
void tunnelCancelNotify(tunnel_t *self, line_t *line, bool upstream, unsigned flags);

/* Sample again if a different turn acts on a fresh consumer level. A
 * pressure request ignores changes reversed before the next observation. */
bool tunnelPressureChanged(tunnel_t *self, line_t *line, bool upstream);

/* An independent protected turn, without waiting for queued work. */
WW_MUST_USE bool tunnelRequestTurn(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* Queued Init on this line has settled. */
WW_MUST_USE bool tunnelNotifyInit(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* No runnable reactions and no queued Payload in this direction. */
WW_MUST_USE bool tunnelNotifyDelivery(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* Delivery settled or an input in this direction parked. */
WW_MUST_USE bool tunnelNotifyDeliveryOrParked(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* The sampled consumer level changed or this output closed. */
WW_MUST_USE bool tunnelNotifyPressure(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* The next receiver can accept control traffic, even under advisory pressure. */
WW_MUST_USE bool tunnelNotifyGateOpen(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* The next receiver is open and consumer pressure has cleared. Both write checks also report output loss. */
WW_MUST_USE bool tunnelNotifyWritable(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* The immediate output edge has closed. */
WW_MUST_USE bool tunnelNotifyOutputSealed(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* The stream reader beyond any declared relays has left. */
WW_MUST_USE bool tunnelNotifyReaderGone(tunnel_t *self, line_t *line, bool upstream, bool drain);
/* This destination has reached low water, below max_pending records and the handoff byte threshold. */
WW_MUST_USE bool tunnelNotifyCapacity(tunnel_t *self, line_t *line, bool upstream, bool drain, size_t max_pending);
/* No runnable events on this line. Parked input may still be waiting. */
WW_MUST_USE bool tunnelNotifyIdle(tunnel_t *self, line_t *line, bool upstream, bool drain);

typedef TunnelCallbackFn TunnelDrainFn;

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
bool             tunnelRunDrain(tunnel_drain_t *token, TunnelDrainFn run, void *userdata);
void             tunnelCancelDrain(tunnel_drain_t *token);
