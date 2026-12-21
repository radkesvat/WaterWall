#include "structure.h"

void kcpserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    if (ls->session->service != l)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    /* The common driver admits the complete input before pressure/output callbacks can reenter. */
    kcpSessionSend(ls->session->engine, buf);
}
