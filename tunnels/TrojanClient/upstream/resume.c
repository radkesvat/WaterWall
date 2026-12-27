#include "internal.h"

void trojanclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    trojanclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kTrojanClientPhaseClosed)
        return;
    if (ls->kind != kTrojanClientLineKindUdpApplication)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }
    trojanclient_lstate_t *carrier = lineGetState(ls->carrier_line, t);
    tunnelInputHoldPressure(&carrier->input_hold, t, ls->carrier_line, false, false);
}
