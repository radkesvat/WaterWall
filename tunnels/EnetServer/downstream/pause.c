#include "EnetServer/structure.h"

void enetserverTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    enetEndpointSetApplicationPaused(t, line, true);
}
