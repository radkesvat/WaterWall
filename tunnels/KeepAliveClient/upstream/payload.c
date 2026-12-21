#include "structure.h"

#include "loggers/network_logger.h"

void keepaliveclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    keepaliveclientSendNormalFrameUpstream(t, l, buf);
}
