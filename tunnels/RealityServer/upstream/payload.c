#include "structure.h"

void realityserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    realityserver_lstate_t *ls = lineGetState(l, t);

    if (ls->terminal_closing)
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ls->mode == kRealityServerModeVisitor && bufferstreamGetLength(&ls->read_stream) == 0)
    {
        discard realityserverForwardToDestination(t, l, buf);
        return;
    }

    realityserverProcessUpstream(t, l, buf);
}
