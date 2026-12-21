#include "EnetServer/structure.h"

void enetserverTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    enetEndpointCarrierFinish(t, line);
}
