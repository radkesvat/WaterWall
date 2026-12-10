#include "structure.h"

void kcpserverTunnelDownStreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
    {
        lineReuseBuffer(l, buf);
        return;
    }
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    /* The common driver admits the complete input before pressure/output callbacks can reenter. */
    kcpSessionSend(ls->session->engine, buf);
}
