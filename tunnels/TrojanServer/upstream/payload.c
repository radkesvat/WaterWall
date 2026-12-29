#include "internal.h"

input_result_t trojanserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    trojanserver_lstate_t *ls = lineGetState(l, t);
    if (ls->line_kind == kTrojanServerLineKindUdpRemote)
    {
        trojanserverDeliverDatagram(t, l, ls, inputTake(input));
        return kInputReady;
    }
    if (ls->phase == kTrojanServerPhaseFallback)
    {
        trojanserverSendFallbackPayload(t, l, ls);
        return kInputReady;
    }
    if (ls->phase == kTrojanServerPhaseWaitInitial && ! trojanserverParseInitial(t, l, ls, input))
        return kInputReady;
    if (ls->phase == kTrojanServerPhaseUdp)
        return trojanserverDrainUdp(t, l, ls, inputStream(input), false);
    return kInputReady;
}
