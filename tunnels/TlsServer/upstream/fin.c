#include "structure.h"

void tlsserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);
    if (ls->fallback_mode)
        fallbackReplayCloseFromPrev(&ls->fallback, t, l);
    else if (tunnelInputHasItem(t, l, true))
        tunnelFailLine(t, l); /* EOF during a required ClientHello prefix. */
}
