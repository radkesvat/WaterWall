#include "structure.h"

void kcpclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientTransport && ls->session != NULL);
    kcp_session_t *engine = kcpclientDetach(ls);
    kcpSessionAbort(engine, kKcpAborted);
    kcpSessionRelease(engine);
}
