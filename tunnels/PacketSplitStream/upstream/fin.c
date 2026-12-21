#include "structure.h"

#include "loggers/network_logger.h"

void packetsplitstreamTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("packetsplitstreamTunnelUpstreamFinish is not supposed to be called");
    abortProgramNow(1);
}
