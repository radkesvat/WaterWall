#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationClient: UpstreamResume is disabled");
    abortProgramNow(1);
}
