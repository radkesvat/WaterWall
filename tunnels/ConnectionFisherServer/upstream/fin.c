#include "structure.h"

void connectionfisherserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    connectionfisherserverLinestateDestroy(t, l);
    tunnelNextUpStreamFinish(t, l);
}
