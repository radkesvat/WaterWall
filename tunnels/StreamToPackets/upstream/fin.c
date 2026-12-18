#include "structure.h"

#include "loggers/network_logger.h"

void streamtopacketsTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(t->chain, l)))
    {
        LOGF("StreamToPackets: unexpected upstream Finish on worker packet line %d", workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }
    // The carrier ends here. Its generation can outlive it on sibling lines.
    streamtopacketsRetireLine(t, l);
}
