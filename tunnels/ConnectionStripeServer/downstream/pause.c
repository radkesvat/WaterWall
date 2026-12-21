#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelDownstreamPause(tunnel_t *t, line_t *line)
{
    connectionstripeSetApplicationPaused(t, line, true);
}
