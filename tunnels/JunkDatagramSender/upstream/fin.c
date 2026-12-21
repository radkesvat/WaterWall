#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderIsWorkerPacketLine(t, l))
    {
        junkdatagramsenderPacketLineFinish(t, l);
        tunnelNextUpstreamFinish(t, l);
        return;
    }

    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    junkdatagramsenderLinestateDestroy(ls);

    tunnelNextUpstreamFinish(t, l);
}
