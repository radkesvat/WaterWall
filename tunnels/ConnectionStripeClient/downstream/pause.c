#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    connectionstripeSetTransportPaused(t, line, true);
}
