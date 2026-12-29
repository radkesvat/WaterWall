#include "structure.h"

#include "loggers/network_logger.h"

void packetgeneratorTunnelOnPrepare(tunnel_t *t)
{
    packetgeneratorPrepareRuntime(t);
}
