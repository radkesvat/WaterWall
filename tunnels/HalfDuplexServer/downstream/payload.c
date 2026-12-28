#include "structure.h"

#include "loggers/network_logger.h"

input_result_t halfduplexserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                    *buf = inputTake(input);
    halfduplexserver_lstate_t *ls = lineGetState(l, t);

    if (LIKELY(ls->download_line != NULL))
    {
        tunnelPrevDownstreamPayload(ls->download_tunnel, ls->download_line, buf);
    }
    else
    {
        lineReuseBuffer(l, buf);
    }
    return kInputReady;
}
