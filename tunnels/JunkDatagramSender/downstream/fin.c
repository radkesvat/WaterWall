#include "structure.h"

#include "loggers/network_logger.h"

void junkdatagramsenderTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    if (junkdatagramsenderIsWorkerPacketLine(t, l))
    {
        junkdatagramsenderPacketLineFinish(t, l);
        tunnelPrevDownstreamFinish(t, l);
        return;
    }

    junkdatagramsender_lstate_t *ls = lineGetState(l, t);
    junkdatagramsenderLinestateDestroy(ls);

    tunnelPrevDownstreamFinish(t, l);
}
