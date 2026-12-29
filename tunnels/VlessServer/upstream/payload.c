#include "internal.h"

input_result_t vlessserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);
    assert(ls->line_kind == kVlessServerLineKindClient);
    if (ls->phase == kVlessServerPhaseFallback)
    {
        vlessserverSendFallbackPayload(t, l, ls);
        return kInputReady;
    }
    if (ls->phase == kVlessServerPhaseTcp)
    {
        inputForward(input);
        return kInputReady;
    }
    if (ls->phase == kVlessServerPhaseWaitInitial && ! vlessserverHandleInitialRequest(t, l, ls, input))
        return kInputReady;
    if (ls->phase == kVlessServerPhaseUdp)
        return vlessserverDrainUdpPackets(t, l, ls, inputStream(input), false);
    return kInputReady;
}
