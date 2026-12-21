#include "EnetClient/structure.h"

void enetclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    enetEndpointApplicationPayload(t, line, buf);
}
