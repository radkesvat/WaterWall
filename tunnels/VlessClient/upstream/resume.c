#include "internal.h"

void vlessclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    vlessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVlessClientPhaseClosed)
        return;
    if (ls->kind != kVlessClientLineKindUdpApplication)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }
    vlessclient_lstate_t *carrier = lineGetState(ls->carrier_line, t);
    tunnelInputHoldPressure(&carrier->input_hold, t, ls->carrier_line, false, false);
}
