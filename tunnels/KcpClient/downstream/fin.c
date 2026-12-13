#include "structure.h"

void kcpclientTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    kcpclient_lstate_t *ls = lineGetState(l, t);
    assert(ls->role == kKcpClientTransport && ls->session != NULL);
    kcpclient_session_t *session = ls->session;
    kcp_session_t       *engine  = session->engine;
    session->transport           = NULL;
    kcpclientLinestateDestroy(ls);
    lineDestroy(l);
    /* A nested Finish during local terminal cleanup already has a dead engine. */
    if (engine != NULL)
        kcpSessionAbort(engine, kKcpAborted);
}
