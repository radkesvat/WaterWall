#include "structure.h"

void tlsserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);

    if (ls->fallback_mode)
    {
        tlsserverLinestateDestroy(ls);
        tunnelPrevDownstreamFinish(t, l);
        return;
    }

    tlsserverFinishTlsOutput(t, l, false);
}
