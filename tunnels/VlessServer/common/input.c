#include "internal.h"

bool vlessserverDrainInput(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls)
{
    if (ls->phase == kVlessServerPhaseWaitInitial)
    {
        if (! vlessserverHandleInitialRequest(t, l, ls))
            return false;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        return vlessserverDrainUdpPackets(t, l, ls);
    }

    return true;
}
