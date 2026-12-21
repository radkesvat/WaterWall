#include "structure.h"

void kcpclientTunnelDownstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientTransport && ls->session != NULL);
    kcpSessionInput(ls->session->engine, buf);
}
