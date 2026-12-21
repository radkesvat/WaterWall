#include "EnetServer/structure.h"

void enetserverTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    enetEndpointSetApplicationPaused(t, line, false);
}
