#pragma once

/* One direction of a parser that keeps a private suffix between turns.
 * While held, later input waits in the dispatcher and the producer stays
 * paused, also behind a transform that cannot see the closed gate.
 * Combine the receiver's own pressure here. The producer gets one Pause
 * and one Resume, after the parked input has drained.
 * Zero-initialize in line state and cancel release with its other waits. */
#include "tunnel_feedback.h"
#include "tunnel_pressure.h"

typedef struct tunnel_input_hold_s
{
    tunnel_feedback_wait_t release;
    tunnel_t              *owner;
    line_t                *line;
    bool                   upstream, held, receiver_paused, pause_sent;
} tunnel_input_hold_t;

static inline void tunnelInputHoldUpdate(void *userdata)
{
    tunnel_input_hold_t *hold  = userdata;
    const bool           pause = hold->held || hold->receiver_paused || tunnelFeedbackPending(&hold->release);
    if (pause == hold->pause_sent || ! tunnelCanSend(hold->owner, hold->line, ! hold->upstream) ||
        (! pause && wloopIsQuiescing(getCurrentWorkerLoop())))
        return;
    hold->pause_sent = pause;
    if (hold->upstream)
        tunnelPrevDownstreamPressure(hold->owner, hold->line, pause);
    else
        tunnelNextUpstreamPressure(hold->owner, hold->line, pause);
}

static inline void tunnelInputHoldPressure(tunnel_input_hold_t *hold, tunnel_t *t, line_t *line, bool upstream,
                                           bool paused)
{
    hold->owner           = t;
    hold->line            = line;
    hold->upstream        = upstream;
    hold->receiver_paused = paused;
    tunnelInputHoldUpdate(hold);
}

/* Call last. An independent release can replay parked input and Finish. */
static inline void tunnelInputHoldSet(tunnel_input_hold_t *hold, tunnel_t *t, line_t *line, bool upstream, bool held)
{
    if (hold->held == held)
        return;
    hold->owner    = t;
    hold->line     = line;
    hold->upstream = upstream;
    hold->held     = held;
    if (held)
        tunnelCancelFeedback(&hold->release);
    else if (hold->pause_sent && tunnelReceiverPayloadPending(t, line, upstream) &&
             ! tunnelDecide(
                 t, line, upstream, kTunnelDecisionInputDrained, false, &hold->release, tunnelInputHoldUpdate, hold))
    {
        tunnelFailLine(t, line);
        return;
    }
    // Block before Pause, and let the parked input run before Resume.
    if (held && lineCanStartWork(line, t))
        tunnelSetPayloadBlocked(t, line, upstream, true);
    tunnelInputHoldUpdate(hold);
    if (! held && lineCanStartWork(line, t))
        tunnelSetPayloadBlocked(t, line, upstream, false);
}

/* Use for a local close that can start in another line's frame. It waits
 * behind older input, and no later parser turn can open the gate. Let that
 * input through first, so that the closed parser recycles it. Call from a
 * flow or loop callback, where the parked input cannot run inline. */
static inline void tunnelInputHoldClose(tunnel_input_hold_t *hold, tunnel_t *t, line_t *line, bool upstream)
{
    if (lineCanStartWork(line, t))
        tunnelInputHoldSet(hold, t, line, upstream, false);
    tunnelCloseFrom(t, line);
}
