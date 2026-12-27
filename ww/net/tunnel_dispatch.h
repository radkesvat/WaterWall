#pragma once

#include "tunnel.h"

/* Runtime only. Canceling the fairness wake leaves the worker's line
 * queues intact for drain. */
enum
{
    // Each eligible exit has separate budgets for deliveries and decisions.
    // Only the scheduled fairness wake can resume a yielded suffix.
    kTunnelDispatchQuantum = 64,
    // One loop iteration can admit more events than a quantum. From the third pass
    // in a row that uses up its events, each has twice as many as the one before.
    kTunnelDispatchCatchUp = 4096
};

void tunnelDispatchQuiesce(worker_t *worker);
void tunnelDispatchDrain(worker_t *worker);

/* Current worker. Has the last pass spent its quantum with ready work left?
 * One poll can report more sockets than a pass has turns. */
bool tunnelDispatchYielded(void);

/* Owner worker. Admit a fresh operation on a normal line, including a
 * timer or loop wake. Check each linked owner before using its work.
 * A flow callback or scoped decision already has admission on its line. */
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
