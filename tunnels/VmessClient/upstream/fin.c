#include "internal.h"

#include "loggers/network_logger.h"

void vmessclientTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    vmessclientCloseLine(t, l, kVmessClientCloseFromPrev);
}
