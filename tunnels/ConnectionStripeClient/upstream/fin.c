#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelUpstreamFinish(tunnel_t *t, line_t *line)
{
    connectionstripeApplicationFinish(t, line);
}
