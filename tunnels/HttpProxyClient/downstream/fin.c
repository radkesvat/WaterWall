#include "internal.h"
#include "loggers/network_logger.h"
#include "tunnel_progress.h"
void httpproxyclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    if (! ls->accepted || hpcResponseBodyIncomplete(ls))
    {
        if (ts->verbose)
            LOGD("HttpProxyClient: response truncated");
        if (ls->accepted || tunnelReceiverPayloadPending(t, l, true))
            tunnelFailLine(t, l);
    }
}
