#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    connectionstripeSetTransportPaused(t, line, false);
}
