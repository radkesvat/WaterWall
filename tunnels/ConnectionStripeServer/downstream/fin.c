#include "ConnectionStripeServer/structure.h"

void connectionstripeserverTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    connectionstripeApplicationFinish(t, line);
}
