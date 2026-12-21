#include "structure.h"

void connectionfisherserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    connectionfisherserverLinestateDestroy(t, l);
    tunnelNextUpstreamFinish(t, l);
}
