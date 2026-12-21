#include "EnetServer/structure.h"

void enetserverTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    enetEndpointSetCarrierPaused(t, line, true);
}
