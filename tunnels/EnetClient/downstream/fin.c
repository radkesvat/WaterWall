#include "EnetClient/structure.h"

void enetclientTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    enetEndpointCarrierFinish(t, line);
}
