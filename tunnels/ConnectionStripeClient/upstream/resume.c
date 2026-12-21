#include "ConnectionStripeClient/structure.h"

void connectionstripeclientTunnelUpstreamResume(tunnel_t *t, line_t *line)
{
    connectionstripeSetApplicationPaused(t, line, false);
}
