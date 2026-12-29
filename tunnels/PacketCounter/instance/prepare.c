#include "structure.h"

#include "loggers/network_logger.h"

void packetcounterTunnelOnPrepare(tunnel_t *t)
{
    packetcounterPrepareRuntime(t);
}
