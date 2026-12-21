#include "EnetClient/structure.h"

void enetclientTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    enetEndpointSetApplicationPaused(t, line, false);
}
