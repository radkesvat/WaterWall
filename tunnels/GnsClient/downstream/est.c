#include "GnsClient/structure.h"

void gnsclientTunnelDownstreamEst(tunnel_t *t, line_t *line)
{
    gnsEndpointCarrierEst(t, line);
}
