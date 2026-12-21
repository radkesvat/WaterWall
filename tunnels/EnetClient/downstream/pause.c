#include "EnetClient/structure.h"

void enetclientTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    enetEndpointSetCarrierPaused(t, line, true);
}
