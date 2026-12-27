#include "internal.h"

void vlessclientTunnelUpstreamPause(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed)
        return;
    if (ls->kind != kVlessClientLineKindUdpApplication)
    {
        tunnelNextUpstreamPause(t, l);
        return;
    }
    vlessclient_lstate_t *carrier = lineGetState(ls->carrier_line, t);
    tunnelInputHoldPressure(&carrier->input_hold, t, ls->carrier_line, false, true);
}
