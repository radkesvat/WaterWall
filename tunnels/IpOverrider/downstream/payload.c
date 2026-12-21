#include "structure.h"

#include "loggers/network_logger.h"

void ipoverriderDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    ipoverriderApplyDownstreamPayload(t, l, buf);
}
