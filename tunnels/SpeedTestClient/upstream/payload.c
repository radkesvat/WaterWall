#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    discard l;
    discard buf;
    LOGF("SpeedTestClient: upstream Payload is disabled");
    abortProgramNow(1);
}
