#pragma once

#include "tunnel.h"

/* Runtime only. Ordinary deferrals are canceled before worker drain.
 * The queue remains in the worker inventory until its lines are settled. */
enum
{
    // Each eligible exit has separate budgets for deliveries and decisions.
    // Only the scheduled fairness wake can resume a yielded suffix.
    kTunnelDispatchQuantum = 64
};

/* Install the host services without changing the node's own handlers. */
void tunnelBindHostCallbacks(tunnel_t *t);
void tunnelDispatchQuiesce(worker_t *worker);
void tunnelDispatchDrain(worker_t *worker);
