#include "GnsClient/structure.h"

void gnsclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    gnsEndpointApplicationPayload(t, line, buf);
}
