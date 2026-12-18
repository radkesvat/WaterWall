#include "structure.h"

#include "loggers/network_logger.h"

void headerserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    headerserverLinestateDestroy(t, l);
    tunnelPrevDownStreamFinish(t, l);
}
