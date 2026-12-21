#include "GnsClient/structure.h"

void gnsclientTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    gnsEndpointSetCarrierPaused(t, line, false);
}
