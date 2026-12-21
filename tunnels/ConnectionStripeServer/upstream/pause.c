#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    connectionstripeSetTransportPaused(t, line, true);
}
