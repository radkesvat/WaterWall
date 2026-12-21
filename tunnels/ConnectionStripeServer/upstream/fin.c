#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    connectionstripeTransportFinish(t, line);
}
