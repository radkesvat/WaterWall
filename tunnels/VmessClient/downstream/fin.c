#include "internal.h"

void vmessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->phase != kVmessClientPhaseClosed && (tunnelInputHasItem(t, l, false) || ls->input_crypto.pending))
    {
        tunnelDeferFinish(t, l);
        vmessclientFinishInput(t, l);
        return;
    }
    vmessclientCloseLine(t, l, kVmessClientCloseFromNext);
}
