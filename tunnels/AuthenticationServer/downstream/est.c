#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelDownstreamEst(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationServer: DownstreamEst is disabled");
    abortProgramNow(1);
}
