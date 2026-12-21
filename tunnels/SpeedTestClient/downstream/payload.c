#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    speedtestclientProcessIncoming(t, l, buf);
}

