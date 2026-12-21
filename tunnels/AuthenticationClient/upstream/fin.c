#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationClient: UpstreamFinish is disabled");
    abortProgramNow(1);
}
