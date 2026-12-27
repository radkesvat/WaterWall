#include "internal.h"

void vmessclientTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase == kVmessClientPhaseClosed)
        return;
    if (ls->kind != kVmessClientLineKindUdpApplication)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }
    vmessclient_lstate_t *carrier = lineGetState(ls->carrier_line, t);
    tunnelInputHoldPressure(&carrier->input_hold, t, ls->carrier_line, false, false);
}
