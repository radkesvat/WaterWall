#pragma once

#include "line_types.h"

/* All directions name the data. Use only on the owner worker of a normal line. */
typedef enum
{
    kTunnelFlowProceed, // Permission to attempt a handoff, without a reservation.
    kTunnelFlowWaiting, // One wake registered. Leave the unsent cursor unchanged.
    kTunnelFlowStopped  // No retry promised. Resolve required output or obsolete work.
} tunnel_progress_t;

typedef void (*TunnelProgressFn)(tunnel_t *self, line_t *line);

/* Combine local reasons before changing this idempotent hold. Publish the
 * work and its wake first. The level changes synchronously. A release
 * keeps the producer paused until queued input has replayed. A call
 * outside a protected callback can service a worker boundary on return. */
void tunnelHoldInput(tunnel_t *self, line_t *line, bool upstream);
void tunnelReleaseInput(tunnel_t *self, line_t *line, bool upstream);

static inline void tunnelHoldUpstreamInput(tunnel_t *self, line_t *line)
{
    tunnelHoldInput(self, line, true);
}

static inline void tunnelHoldDownstreamInput(tunnel_t *self, line_t *line)
{
    tunnelHoldInput(self, line, false);
}

static inline void tunnelReleaseUpstreamInput(tunnel_t *self, line_t *line)
{
    tunnelReleaseInput(self, line, true);
}

static inline void tunnelReleaseDownstreamInput(tunnel_t *self, line_t *line)
{
    tunnelReleaseInput(self, line, false);
}

/* Forward an admitted input directly. Before creating a fresh piece use
 * Produce, which observes queue watermarks. For private output use Write,
 * which checks for a gate or earlier work at the first consumer. Both respect pressure.
 * Each normal slot has one retry per data direction. Repeating the same
 * check while parked or ready returns Waiting. Switching roles while a
 * retry is pending fails the line. Finish or cancel the old job first.
 * Register onRetryUpstream or onRetryDownstream if the job can wait.
 * Publish its cursor before checking and check again on every turn.
 * Outside a protected callback the retry can run before the call returns. */
WW_MUST_USE tunnel_progress_t tunnelProduce(tunnel_t *self, line_t *line, bool upstream);
WW_MUST_USE tunnel_progress_t tunnelWrite(tunnel_t *self, line_t *line, bool upstream);

WW_MUST_USE static inline tunnel_progress_t tunnelProduceUpstream(tunnel_t *self, line_t *line)
{
    return tunnelProduce(self, line, true);
}

WW_MUST_USE static inline tunnel_progress_t tunnelProduceDownstream(tunnel_t *self, line_t *line)
{
    return tunnelProduce(self, line, false);
}

WW_MUST_USE static inline tunnel_progress_t tunnelWriteUpstream(tunnel_t *self, line_t *line)
{
    return tunnelWrite(self, line, true);
}

WW_MUST_USE static inline tunnel_progress_t tunnelWriteDownstream(tunnel_t *self, line_t *line)
{
    return tunnelWrite(self, line, false);
}

/* Yield a bounded turn even with no backlog. The retry uses the same
 * readiness rule as the corresponding Produce or Write check. */
WW_MUST_USE tunnel_progress_t tunnelYieldProducer(tunnel_t *self, line_t *line, bool upstream);
WW_MUST_USE tunnel_progress_t tunnelYieldWriter(tunnel_t *self, line_t *line, bool upstream);

WW_MUST_USE static inline tunnel_progress_t tunnelYieldUpstreamProducer(tunnel_t *self, line_t *line)
{
    return tunnelYieldProducer(self, line, true);
}

WW_MUST_USE static inline tunnel_progress_t tunnelYieldDownstreamProducer(tunnel_t *self, line_t *line)
{
    return tunnelYieldProducer(self, line, false);
}

/* Cancel only this data direction's pending retry, including a ready turn
 * or a writer drain whose work has been settled or taken over. Repeated
 * cancellation is harmless. Input release and pressure stay independent. */
void tunnelCancelRetry(tunnel_t *self, line_t *line, bool upstream);

static inline void tunnelCancelUpstreamRetry(tunnel_t *self, line_t *line)
{
    tunnelCancelRetry(self, line, true);
}

static inline void tunnelCancelDownstreamRetry(tunnel_t *self, line_t *line)
{
    tunnelCancelRetry(self, line, false);
}
