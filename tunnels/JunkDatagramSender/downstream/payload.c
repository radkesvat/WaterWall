#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    if (! ls->publication_open)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    tunnelPrevDownstreamPayload(t, l, buf);
}
