#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_progress.h"
void hpcFinishResponse(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    if (! ls->accepted || hpcResponseBodyIncomplete(ls))
    {
        if (ts->verbose)
            LOGD("HttpProxyClient: response truncated");
        if (ls->accepted || ls->header_started || tunnelReceiverPayloadPending(t, l, true))
            tunnelFailLine(t, l);
    }
}

void httpproxyclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (! tunnelInputHasItem(t, l, false))
    {
        hpcFinishResponse(t, l);
        return;
    }
    tunnelDeferFinish(t, l);
    hpcDrainResponse(t, l);
}
