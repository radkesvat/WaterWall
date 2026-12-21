#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerTunnelDownstreamInit(tunnel_t *t, line_t *l)
{
    udplistenerRequireCurrentLineWorker(l, "downstream Init");
    discard t;
    LOGF("UdpListener: Downstream Init is disabled");
    abortProgramNow(1);
}
