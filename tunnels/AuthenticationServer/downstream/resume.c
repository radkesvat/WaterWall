#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationServer: DownstreamResume is disabled");
    abortProgramNow(1);
}
