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
