#include "structure.h"

void realityclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    realityclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kRealityClientPhaseTerminal)
    {
        return;
    }
    if (ls->phase != kRealityClientPhaseRealityActive)
    {
        /* TLS completion alone cannot release a TLS 1.3 upload. Keep
         * reading the authenticated handoff ACK on this transport. */
        ls->read_paused = true;
        return;
    }
    tunnelNextUpstreamPause(t, l);
}
