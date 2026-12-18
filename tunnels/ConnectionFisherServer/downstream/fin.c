#include "structure.h"

void connectionfisherserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    connectionfisherserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
