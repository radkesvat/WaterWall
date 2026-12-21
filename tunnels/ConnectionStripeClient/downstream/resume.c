#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    connectionstripeSetTransportPaused(t, line, false);
}
