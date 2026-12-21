#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationServer: DownstreamFinish is disabled");
    abortProgramNow(1);
}
