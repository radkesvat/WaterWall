#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelUpstreamPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    connectionstripeApplicationPayload(t, line, buf);
}
