#include "structure.h"

#include "loggers/network_logger.h"

void preconnectserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (ls->phase != kPreConnectServerPhaseOpening)
    {
        LOGW("PreConnectServer: unexpected downstream payload before the next node was opened");
        lineReuseBuffer(l, buf);
        preconnectserverCloseLineFromDownstream(t, l);
        return;
    }
    tunnelPrevDownStreamPayload(t, l, buf);
}
