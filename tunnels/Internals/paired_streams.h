#pragma once

#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

/* A paired protocol joins distinct normal lines. Sample the live destination
 * at binding and after each change. A sealed destination withdraws its hold
 * and cannot wake the source again. Cancel before unlinking the association. */
static inline bool pairedConsumerPaused(tunnel_t *t, line_t *destination, bool upstream)
{
    if (! tunnelCanSend(t, destination, upstream))
    {
        tunnelCancelNotify(t, destination, upstream, kNotifyPressure);
        return false;
    }
    // Reading both halves together also updates the baseline for the half
    // whose prior wake may still be queued.
    const bool armed = tunnelNotifyPressure(t, destination, upstream, false);
    discard    armed; // A closing slot or worker owns the remaining cleanup.
    return tunnelConsumerPaused(t, destination, upstream);
}

/* A private piece stays charged to its queue until the actual destination
 * accepts writes. A sealed output goes through the caller's refusal path. */
static inline bool pairedWaitWritable(tunnel_t *t, line_t *destination, bool upstream)
{
    if (! tunnelCanSend(t, destination, upstream) ||
        (! tunnelConsumerPaused(t, destination, upstream) && ! tunnelNeighborPayloadBlocked(t, destination, upstream)))
        return false;
    const bool armed = tunnelNotifyWritable(t, destination, upstream, false);
    discard    armed; // Quiescence or a pending close cancels the private cursor.
    return true;
}

/* The paired protocol accepts in-flight bytes into its own bounded storage. */
static inline void pairedSourcePressure(tunnel_t *t, line_t *source, bool upstream, bool paused)
{
    if (! tunnelDispatchAdmitCallback(source, t))
        return;
    if (paused)
        tunnelHoldPressure(t, source, upstream);
    else
        tunnelReleaseInput(t, source, upstream);
}
