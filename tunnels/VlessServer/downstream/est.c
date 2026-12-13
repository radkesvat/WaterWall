#include "internal.h"

void vlessserverTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        return;
    }

    if (ls->line_kind == kVlessServerLineKindClient && ls->phase == kVlessServerPhaseUdp)
    {
        return;
    }

    if (ls->phase == kVlessServerPhaseFallback)
    {
        tunnelPrevDownStreamEst(t, l);
        return;
    }

    vlessserverOnSelectedEstablished(t, l, ls);
}
