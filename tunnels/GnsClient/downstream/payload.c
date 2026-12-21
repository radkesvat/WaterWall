#include "GnsClient/structure.h"

void gnsclientTunnelDownstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    gnsEndpointCarrierPayload(t, line, buf);
}
