#include "structure.h"

input_result_t preconnectclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                    *buf = inputTake(input);
    preconnectclient_lstate_t *ls = lineGetState(l, t);
    if (ls->spare != NULL)
        tunnelNextUpstreamPayload(t, ls->spare->carrier, buf);
    else
        lineReuseBuffer(l, buf);
    return kInputReady;
}
