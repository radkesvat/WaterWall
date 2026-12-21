#include "structure.h"

#include "loggers/network_logger.h"

void packetsplitstreamTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("packetsplitstreamTunnelDownstreamFinish is not supposed to be called");
    abortProgramNow(1);
}
