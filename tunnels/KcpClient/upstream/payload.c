#include "structure.h"

input_result_t kcpclientTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t             *buf = inputTake(input);
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientApplication && ls->session != NULL);
    kcpSessionSend(ls->session->engine, buf);
    return kInputReady;
}
