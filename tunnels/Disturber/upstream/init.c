#include "structure.h"

#include "loggers/network_logger.h"

void disturberTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    disturber_tstate_t *ts = tunnelGetState(t);
    disturber_lstate_t *ls = lineGetState(l, t);

    disturberLinestateInitialize(ls, ts);

    if (ts->disturb_upstream && nonCryptoPercentGateStep(&ls->upstream.instant_close_gate))
    {
        LOGD("Disturber: Closing upstream direction instantly");
        if (! disturberIsWorkerPacketLine(t, l))
        {
            tunnelCloseFrom(t, l, disturberLinestateDestroy);
            return;
        }
        ls->upstream.is_deadhang = true;
    }

    tunnelNextUpstreamInit(t, l);
}
