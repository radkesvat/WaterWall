#include "EnetClient/structure.h"

void enetclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    enetEndpointCarrierPayload(t, line, buf);
}
