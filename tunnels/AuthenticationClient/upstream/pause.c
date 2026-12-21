#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationClient: UpstreamPause is disabled");
    abortProgramNow(1);
}
