#include "structure.h"

input_result_t kcpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t             *buf = inputTake(incoming);
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
    {
        lineReuseBuffer(l, buf);
        return kInputReady;
    }
    /* The common driver admits the complete input before pressure/output callbacks can reenter. */
    kcpSessionSend(ls->session->engine, buf);
    return kInputReady;
}
