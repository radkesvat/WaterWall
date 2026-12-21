#include "EnetServer/structure.h"

void enetserverTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    enetEndpointSetCarrierPaused(t, line, false);
}
