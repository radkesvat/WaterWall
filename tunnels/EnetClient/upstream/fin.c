#include "EnetClient/structure.h"

void enetclientTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    enetEndpointApplicationFinish(t, line);
}
