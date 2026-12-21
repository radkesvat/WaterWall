#include "structure.h"

#include "loggers/network_logger.h"

void udpconnectorTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    udpconnectorLinestateDestroy(t, l);
}
