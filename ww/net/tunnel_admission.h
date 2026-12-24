#pragma once

#include "line_types.h"
#include "shiftbuffer.h"
#include "tunnel_feedback.h"

enum
{
    // Stream producers leave space for framing. Datagram boundaries are indivisible.
    kTunnelPayloadHandoffBytes = 1U << 20
};

/* In-tree accounting and completion helpers. External forwarders continue
 * to use the host dispatch callback in tunnel.h. */
typedef enum
{
    kTunnelPayloadRefused,
    kTunnelPayloadInline,
    kTunnelPayloadQueued
} tunnel_payload_result_t;

/* Optional delivery obligation. The descriptor is copied. Its context
 * transfers on every outcome and must survive until settle on this worker.
 * commit runs immediately before eligible entry and cannot call out.
 * settle runs once, after return or on cancellation, with the line
 * allocation still held. A queued delivery can outlive either protocol slot. */
typedef struct
{
    void *context;
    bool (*commit)(void *context);
    void (*settle)(void *context, bool delivered);
} tunnel_payload_delivery_t;

/* Submit to the selected neighbor on a normal line. Takes the buffer on
 * every result. An optional sticky marker is set before inline entry or
 * after enqueue, never retained or reset. Neither success proves receipt
 * on the wire or completion of queued feedback. A direct call outside a
 * callback can return after the line has closed. */
tunnel_payload_result_t tunnelSubmitPayload(tunnel_t *self, line_t *line, bool upstream, sbuf_t *payload,
                                            bool *admitted, const tunnel_payload_delivery_t *delivery);

/* A same-direction Payload submitted to a busy receiver waits in the FIFO.
 * The first query identifies that delivery. The second tells the running
 * receiver whether another payload queued behind its current callback. */
bool tunnelPayloadIsReplay(tunnel_t *self, line_t *line);
bool tunnelFrameHasQueuedReplay(tunnel_t *self, line_t *line);

/* Hold this receiver's own Payload while it works through input which it
 * already accepted. Unlike a plain block, the receiver has armed its own
 * wake and needs no Resume, so an ordered Finish waits for the end of the
 * hold. The optional wait is the one the receiver uses when its output has
 * to settle first. Finish proceeds while that output is refused, directly
 * or behind other paced receivers, because only a Resume could end the hold.
 * Keep the wait in place until the hold ends. Block turns the hold into a refusal and
 * releases a waiting Finish. Unblock ends either kind. */
void tunnelPacePayload(tunnel_t *self, line_t *line, bool upstream, const tunnel_feedback_wait_t *wait);

/* In-tree owner-worker queries. Fits checks queue space without reserving
 * it or taking the buffer. Inline delivery needs no space. */
bool tunnelPayloadFitsQueue(const line_t *line, bool upstream, const sbuf_t *buf);

/* Include an inline handoff to the selected neighbor. Useful when a middle
 * writer's parked input already occupies the directional allowance. */
bool tunnelNeighborPayloadFits(tunnel_t *self, line_t *line, bool upstream, const sbuf_t *buf);

/* Input in this direction, or the selected neighbor before it holds any,
 * cannot go on without a Resume. A receiver that only paces itself can. */
bool tunnelNeighborPayloadRefused(tunnel_t *self, line_t *line, bool upstream);

/* Bound the work a coalesced reader hands to a different normal line.
 * The runnable count alone cannot see a blocked delivery. Advisory only. */
bool tunnelPayloadShouldYield(const line_t *line, bool upstream);

/* Also bound runnable work on the destination, including control events
 * in either direction. The caller still bounds its own inline work and
 * checks the actual buffer against the queue before a required handoff. */
static inline bool tunnelPayloadBatchShouldYield(const line_t *line, bool upstream, size_t max_events)
{
    return tunnelPayloadShouldYield(line, upstream) || lineRunnableEventCount(line) >= max_events;
}

/* Cached monotonic arrival time of queued input, including same-direction
 * inline relays. Direct input uses the current owner loop's cached time. */
uint64_t tunnelPayloadTimeMS(tunnel_t *self, line_t *line);

/* Keep each datagram's endpoints even when a later hop selects a stream
 * carrier. The optional selector folds the live transport choice into the
 * queued route at delivery. It may not call out or use retired slot state. */
typedef void (*TunnelRouteReconcile)(routing_context_t *queued, const routing_context_t *live);
void tunnelSnapshotPayloadRoute(tunnel_t *self, line_t *line, TunnelRouteReconcile reconcile);
