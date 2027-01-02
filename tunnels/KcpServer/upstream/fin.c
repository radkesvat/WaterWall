#include "structure.h"

void kcpserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    kcpserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->carrier && ! ls->session);
    /* Never reflect Finish toward the borrowed carrier's owner. */
    kcpserverCarrierClose(ls->carrier, false);
}
