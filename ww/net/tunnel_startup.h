#pragma once

#include "line.h"
#include "tunnel_pressure.h"

/* A borrowed stream can wait for an independent reply or lookup. Hold the
 * source once, and let dispatch keep in-flight uploads at this receiver.
 * The owner must have a deadline or another terminal path for the wait. */
typedef struct tunnel_startup_s
{
    tunnel_feedback_wait_t release;
    tunnel_t              *owner;
    line_t                *line;
    bool                   ready;
    bool                   next_paused;
    bool                   pause_sent;
    bool                   transparent;
    bool                   keep_gate;
} tunnel_startup_t;

/* Start inside upstream Init, before handing control to another producer. */
static inline void tunnelStartupHold(tunnel_startup_t *startup, tunnel_t *t, line_t *line)
{
    assert(! line->is_packet_line && startup->owner == NULL);
    *startup = (tunnel_startup_t) {.owner = t, .line = line, .pause_sent = true};
    tunnelBlockUpstreamPayload(t, line);
    tunnelPrevDownstreamPause(t, line);
}

static inline void tunnelStartupSettled(void *userdata);

WW_MUST_USE static inline bool tunnelStartupWait(tunnel_startup_t *startup, tunnel_decision_kind_t kind)
{
    return tunnelDecide(
        startup->owner, startup->line, true, kind, false, &startup->release, tunnelStartupSettled, startup);
}

/* The last upload can have a Pause on its way back. Wait for that reaction
 * independently of earlier hops that still need this receiver's Resume. */
static inline void tunnelStartupSettled(void *userdata)
{
    tunnel_startup_t *startup = userdata;
    tunnel_t         *t       = startup->owner;
    line_t           *line    = startup->line;
    if (tunnelReceiverPayloadPending(t, line, true) || tunnelPressurePending(t, line, true))
    {
        if (! tunnelStartupWait(startup,
                                tunnelReceiverPayloadPending(t, line, true) ? kTunnelDecisionInputDrained
                                                                            : kTunnelDecisionPressure))
            tunnelFailLine(t, line);
        return;
    }

    const bool paused      = startup->next_paused;
    const bool transparent = startup->transparent;
    if (startup->keep_gate)
    {
        if (paused)
            return; // The consumer's Resume reopens the input.
        startup->pause_sent = false;
    }
    else
    {
        *startup = (tunnel_startup_t) {0};
        /* A last-write Pause already matches the source's permission. Once
         * replay ends an ordinary relay can forward in-flight input again. */
        if (paused)
            tunnelUnblockUpstreamPayload(t, line);
    }
    if (! paused)
        tunnelPrevDownstreamResume(t, line);
    if (transparent)
        tunnelMakeTransparent(t, line);
}

/* During negotiation a Resume can clear only the transport's hold.
 * A gated transform keeps using its input gate after negotiation.
 * An independent producer retains the line allocation across this call. */
static inline void tunnelStartupPressure(tunnel_startup_t *startup, tunnel_t *t, line_t *line, bool paused)
{
    if (startup->owner == NULL)
    {
        tunnelPrevDownstreamPressure(t, line, paused);
        return;
    }
    if (startup->next_paused == paused)
        return;
    startup->next_paused = paused;
    if (! startup->ready)
        return;
    if (paused)
    {
        tunnelBlockUpstreamPayload(t, line);
        if (! startup->pause_sent)
        {
            startup->pause_sent = true;
            tunnelPrevDownstreamPause(t, line);
        }
        return;
    }

    tunnelUnblockUpstreamPayload(t, line);
    // Outside a dispatch frame replay can reach Finish before Unblock returns.
    if (! lineCanStartWork(line, t) || ! startup->owner)
        return;
    if (! tunnelFeedbackPending(&startup->release) && ! tunnelStartupWait(startup, kTunnelDecisionInputDrained))
        tunnelFailLine(t, line);
}

/* Cancel release before teardown. With transparent set, WW retires the
 * protocol after replay and keeps forwarding through this exact slot.
 * Independent callers hold the line allocation across this operation. */
WW_MUST_USE static inline bool tunnelStartupOpen(tunnel_startup_t *startup, bool transparent)
{
    assert(startup->owner != NULL && ! startup->ready && ! tunnelFeedbackPending(&startup->release));
    startup->transparent = transparent;
    startup->ready       = true;
    if (! startup->next_paused)
    {
        tunnel_t *owner = startup->owner;
        line_t   *line  = startup->line;
        tunnelUnblockUpstreamPayload(owner, line);
        /* Synchronous replay can finish the slot or settle a nested
         * pressure release. There is then no new release to schedule. */
        if (! lineCanStartWork(line, owner) || ! startup->owner || tunnelFeedbackPending(&startup->release))
            return true;
    }
    return tunnelStartupWait(startup, kTunnelDecisionInputDrained);
}

WW_MUST_USE static inline bool tunnelStartupOpenGated(tunnel_startup_t *startup)
{
    startup->keep_gate = true;
    return tunnelStartupOpen(startup, false);
}
