#pragma once

#include "tunnel.h"

/* Runtime only. Canceling the fairness wake leaves the worker's line
 * queues intact for drain. */
enum
{
    // Each eligible exit has separate budgets for deliveries and progress callbacks.
    // Only the scheduled fairness wake can resume a yielded suffix.
    kTunnelDispatchQuantum = 64
};

void tunnelDispatchQuiesce(worker_t *worker);
void tunnelDispatchDrain(worker_t *worker);

/* Owner-only diagnostic. A pipe can carry an orderly failure to its
 * peer, without also transferring any permission to answer. */
void dispatchRecordFailure(line_t *line, tunnel_t *source, line_failure_t cause, line_failure_direction_t direction,
                           int error);

/* A PipeTunnel can take a whole arrival before discovering that one
 * of its pieces must wait. Stage that owned piece in the wrapper's WW
 * cursor, ahead of later submissions. Takes ownership on every result. */
WW_MUST_USE bool tunnelStagePipeInput(tunnel_t *wrapper, line_t *line, bool upstream, sbuf_t *piece);

/* Independent root available, regardless of queued events or admission. */
bool tunnelDispatchCanStartRoot(const line_t *line);

/* Owner worker. Query admission for a linked owner before using its work.
 * This does not enter a frame. Use tunnelRunRoot or tunnelRunCallback
 * for independent normal-line protocol entry. */
bool tunnelDispatchAdmitCallback(line_t *line, tunnel_t *owner);

/* Owner worker. Check only expiry and Abort for an otherwise authorized
 * operation, such as a write retry during Finish. Both helpers request
 * Abort on expiry even before the table sweep. Neither holds a reference. */
bool tunnelDispatchHasTime(line_t *line);

/* Owner worker, normal lines only. Has close permanently sealed this
 * output edge? A pending Init, pressure or deadline alone cannot seal it.
 * This only observes the edge. The caller still needs normal admission. */
bool tunnelOutputSealed(tunnel_t *self, line_t *line, bool upstream);

/* Normal streams only. Look through transparent or explicitly declared
 * relays for a sealed output. This never changes admission or Finish order. */
bool tunnelStreamReaderGone(tunnel_t *self, line_t *line, bool upstream);
