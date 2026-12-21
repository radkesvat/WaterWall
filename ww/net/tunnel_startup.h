#pragma once

#include "line.h"

/* A borrowed stream can wait for an independent reply or lookup. Hold the
 * source once, and let dispatch keep in-flight uploads at this receiver.
 * The owner must have a deadline or another terminal path for the wait. */
typedef struct tunnel_startup_s
{
    tunnel_feedback_wait_t release;
    tunnel_t              *owner;
    line_t                *line;
    TunnelSlotCleanup      transparent_cleanup;
    bool                   ready;
    bool                   next_paused;
} tunnel_startup_t;

/* Start inside upstream Init, before handing control to another producer. */
static inline void tunnelStartupHold(tunnel_startup_t *startup, tunnel_t *t, line_t *line)
{
    assert(! line->is_packet_line && startup->owner == NULL);
    *startup = (tunnel_startup_t) {.owner = t, .line = line};
    tunnelBlockUpstreamPayload(t, line);
    tunnelPrevDownstreamPause(t, line);
}

/* During negotiation a Resume can clear only the transport's hold.
 * During replay each new Pause stops delivery before the next upload.
 * Outside startup the node is an ordinary pressure relay. */
static inline void tunnelStartupPressure(tunnel_startup_t *startup, tunnel_t *t, line_t *line, bool paused)
{
    if (startup->owner == NULL)
    {
        if (paused)
            tunnelPrevDownstreamPause(t, line);
        else
            tunnelPrevDownstreamResume(t, line);
        return;
    }

    if (startup->next_paused == paused)
        return;
    startup->next_paused = paused;
    if (! startup->ready)
        return;
    if (paused)
        tunnelBlockUpstreamPayload(t, line);
    else
        tunnelUnblockUpstreamPayload(t, line);
}

static inline void tunnelStartupSettled(void *userdata)
{
    tunnel_startup_t *startup = userdata;
    tunnel_t         *t       = startup->owner;
    line_t           *line    = startup->line;
    if (! lineCanStartWork(line, t))
        return;

    const bool        paused  = startup->next_paused;
    TunnelSlotCleanup cleanup = startup->transparent_cleanup;
    *startup                  = (tunnel_startup_t) {0};
    /* A last-write Pause already matches the source's permission. Once
     * the backlog is empty, future in-flight input can pass as usual. */
    if (paused)
        tunnelUnblockUpstreamPayload(t, line);
    else
        tunnelPrevDownstreamResume(t, line);
    if (cleanup != NULL && lineCanStartWork(line, t))
        tunnelMakeTransparent(t, line, cleanup);
}

/* Open from a flow or feedback callback. Wait only for this receiver:
 * an earlier hop on the same line may itself be waiting for our Resume.
 * Pass a destructor to become transparent after the last write's feedback.
 * On refusal the caller closes its slot. Cancel release before teardown. */
WW_MUST_USE static inline bool tunnelStartupOpen(tunnel_startup_t *startup, TunnelSlotCleanup cleanup)
{
    tunnel_t *t    = startup->owner;
    line_t   *line = startup->line;
    assert(t != NULL && ! tunnelFeedbackPending(&startup->release));
    startup->transparent_cleanup = cleanup;
    startup->ready               = true;
    if (! startup->next_paused)
        tunnelUnblockUpstreamPayload(t, line);
    return tunnelAfterReceiverPayload(t, line, true, &startup->release, tunnelStartupSettled, startup);
}
