#include "structure.h"

input_result_t kcpserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t             *buf = inputTake(input);
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerCarrier && ls->carrier != NULL);
    kcpserverCarrierInput(ls->carrier, buf);
    return kInputReady;
}
