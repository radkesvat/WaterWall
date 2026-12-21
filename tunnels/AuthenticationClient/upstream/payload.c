#include "structure.h"

#include "loggers/network_logger.h"

void authenticationclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    discard l;
    discard buf;
    LOGF("AuthenticationClient: UpstreamPayload is disabled");
    abortProgramNow(1);
}
