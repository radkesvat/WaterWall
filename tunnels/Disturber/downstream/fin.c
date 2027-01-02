#include "structure.h"

void disturberTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (disturberIsWorkerPacketLine(t, l))
    {
        // Close both publication gates before forwarding Finish on the shared line.
        disturberLinestateDestroy(t, l);
        tunnelPrevDownstreamFinish(t, l);
    }
}
