#include "structure.h"

void sniffrouterTunnelUpStreamEst(tunnel_t *t, line_t *l)
{
    sniffrouter_lstate_t *ls = lineGetState(l, t);

    // Configured targets suppress upstream Est even when their entry equals next.
    if (ls->route_kind == kSniffRouteDefault)
    {
        tunnelNextUpStreamEst(t, l);
    }
}
