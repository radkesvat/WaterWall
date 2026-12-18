#include "structure.h"

#include "loggers/network_logger.h"

void ptcTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(t->chain, l)))
    {
        LOGF("PacketsToConnection: unexpected downstream Finish on worker packet line %d",
             workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }
    ptcCloseLineFromDownstream(t, l);
}
