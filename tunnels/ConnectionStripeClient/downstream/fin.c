#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelDownstreamFinish(tunnel_t *t, line_t *line)
{
    connectionstripeTransportFinish(t, line);
}
