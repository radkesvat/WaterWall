#include "structure.h"

void disturberTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (disturberIsWorkerPacketLine(t, l))
    {
        // Close both publication gates before forwarding Finish on the shared line.
        disturberLinestateDestroy(t, l);
        tunnelNextUpstreamFinish(t, l);
    }
}
