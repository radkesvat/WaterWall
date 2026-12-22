#pragma once

#include "tunnel.h"

/* Relay one producer notification, including repeats. A node with a local
 * hold combines it with received pressure before calling these helpers.
 * The direction names the notification, opposite to the payload it slows. */
static inline void tunnelPrevDownstreamPressure(tunnel_t *self, line_t *line, bool paused)
{
    if (paused)
        tunnelPrevDownstreamPause(self, line);
    else
        tunnelPrevDownstreamResume(self, line);
}

static inline void tunnelNextUpstreamPressure(tunnel_t *self, line_t *line, bool paused)
{
    if (paused)
        tunnelNextUpstreamPause(self, line);
    else
        tunnelNextUpstreamResume(self, line);
}
