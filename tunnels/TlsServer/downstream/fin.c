#include "structure.h"

void tlsserverTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);

    if (! ls->fallback_mode)
        tlsserverFinishTlsOutput(t, l, false);
}
