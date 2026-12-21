#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    loggertunnelHandlePayload(t, buf, true);

    tunnelNextUpstreamPayload(t, l, buf);
}
