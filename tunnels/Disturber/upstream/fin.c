#include "structure.h"

void disturberTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (disturberIsWorkerPacketLine(t, l))
    {
        /* A packet line is persistent, but Disturber is a transparent middle
         * transform: settle retained bytes and propagate the directional close. */
        disturberPacketLineFinish(t, l);
        tunnelNextUpstreamFinish(t, l);
    }
}
