#include "EnetClient/structure.h"

void enetclientTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    enetEndpointSetCarrierPaused(t, line, false);
}
