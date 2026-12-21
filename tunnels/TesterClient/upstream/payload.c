#include "structure.h"

#include "loggers/network_logger.h"

void testerclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    discard t;
    discard l;
    discard buf;
    LOGF("TesterClient: upstreamPayload disabled");
    abortProgramNow(1);
}
