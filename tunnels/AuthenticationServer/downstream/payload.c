#include "structure.h"

#include "loggers/network_logger.h"

void authenticationserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    lineReuseBuffer(l, buf);
    LOGF("AuthenticationServer: DownstreamPayload is disabled");
    abortProgramNow(1);
}
