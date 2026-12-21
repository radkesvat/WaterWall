#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
    LOGF("AuthenticationClient: UpstreamInit is disabled; this node owns its control line");
    abortProgramNow(1);
}
