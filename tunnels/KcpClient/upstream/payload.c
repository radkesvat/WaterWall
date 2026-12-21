#include "structure.h"

void kcpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpSessionSend(ls->session->engine, buf);
}
