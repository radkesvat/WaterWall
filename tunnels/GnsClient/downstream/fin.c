#include "GnsClient/structure.h"

void gnsclientTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    gnsEndpointCarrierFinish(t, line);
}
