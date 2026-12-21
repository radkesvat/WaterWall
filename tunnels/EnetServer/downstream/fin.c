#include "EnetServer/structure.h"

void enetserverTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    enetEndpointApplicationFinish(t, line);
}
