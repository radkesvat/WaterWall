#include "GnsClient/structure.h"

void gnsclientTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    gnsEndpointApplicationFinish(t, line);
}
