#include "structure.h"

void sniffrouterTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    sniffrouterCleanup(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
