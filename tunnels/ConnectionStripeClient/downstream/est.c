#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelDownstreamEst(tunnel_t *t, line_t *line)
{
    connectionstripeClientTransportEstablished(t, line);
}
