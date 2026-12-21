#include "EnetClient/structure.h"

void enetclientTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    enetEndpointSetApplicationPaused(t, line, true);
}
