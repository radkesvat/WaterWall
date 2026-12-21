#include "structure.h"

void connectionfisherserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    connectionfisherserverLinestateDestroy(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
