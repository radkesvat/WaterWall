#include "internal.h"

void vmessclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    vmessclient_lstate_t *ls = lineGetState(l, t);
    if (ls->kind == kVmessClientLineKindDirect && vmessRecordReaderIncomplete(&ls->record_reader))
    {
        vmessclientSetReason(
            ls, ls->record_reader.prefix_filled ? kVmessClientReasonLengthFailure : kVmessClientReasonBodyFailure);
        tunnelFailLine(t, l);
        return;
    }
    vmessclientCloseLine(t, l, kVmessClientCloseFromNext);
}
