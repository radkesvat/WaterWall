#include "structure.h"

void kcpserverTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kKcpServerRetiringService)
    {
        kcpserverLinestateDestroy(ls);
        lineDestroy(l);
        return;
    }
    assert(ls->kind == kKcpServerService && ls->session != NULL);
    kcpserverFinishService(ls->session);
}
