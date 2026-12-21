#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelDownstreamResume(tunnel_t *t, line_t *line)
{
    connectionstripeSetApplicationPaused(t, line, false);
}
