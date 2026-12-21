#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (! ls->gate.opened)
    {
        LOGW("PreConnectServer: unexpected downstream payload before the next node was opened");
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l, preconnectserverLinestateDestroy);
        return;
    }
    tunnelPrevDownstreamPayload(t, l, buf);
}
