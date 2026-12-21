#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    connectionstripeTransportPayload(t, line, buf);
}
