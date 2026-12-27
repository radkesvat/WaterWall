#include "structure.h"

void domainresolverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (! l->is_packet_line)
        return;
    domainresolverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
