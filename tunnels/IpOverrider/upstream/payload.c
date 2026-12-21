#include "structure.h"

#include "loggers/network_logger.h"

void ipoverriderUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ipoverriderApplyUpstreamPayload(t, l, buf);
}
