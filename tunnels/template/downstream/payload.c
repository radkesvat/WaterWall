#include "structure.h"

#include "loggers/network_logger.h"

void templateTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    tunnelPrevDownstreamPayload(t, l, buf);
}
