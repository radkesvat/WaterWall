#include "structure.h"

#include "loggers/network_logger.h"

void loggertunnelTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    loggertunnelHandlePayload(t, buf, false);

    tunnelPrevDownstreamPayload(t, l, buf);
}
