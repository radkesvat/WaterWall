#include "GnsClient/structure.h"

void gnsclientTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    gnsEndpointSetCarrierPaused(t, line, true);
}
