#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    connectionstripeSetApplicationPaused(t, line, true);
}
