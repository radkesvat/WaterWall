#include "GnsClient/structure.h"

void gnsclientTunnelUpstreamInit(tunnel_t *t, line_t *line)
{
    gnsEndpointClientInit(t, line);
}
