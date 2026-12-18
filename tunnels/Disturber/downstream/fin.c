#include "structure.h"

#include "loggers/network_logger.h"

void disturberTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    if (disturberIsWorkerPacketLine(t, l))
    {
        /* A packet line is persistent, but Disturber is a transparent middle
         * transform: settle retained bytes and propagate the directional close. */
        disturberPacketLineFinish(t, l);
        tunnelPrevDownStreamFinish(t, l);
        return;
    }

    disturberLinestateDestroy(t, l);

    tunnelPrevDownStreamFinish(t, l);
}
