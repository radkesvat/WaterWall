#include "structure.h"

#include "loggers/network_logger.h"

input_result_t preconnectserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                    *buf = inputTake(input);
    preconnectserver_lstate_t *ls = lineGetState(l, t);

    if (! ls->gate.opened)
    {
        LOGW("PreConnectServer: unexpected downstream payload before the next node was opened");
        lineReuseBuffer(l, buf);
        tunnelCloseFrom(t, l);
        return kInputReady;
    }
    tunnelPrevDownstreamPayload(t, l, buf);
    return kInputReady;
}
