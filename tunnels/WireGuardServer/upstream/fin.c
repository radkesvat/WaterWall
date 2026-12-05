#include "WireGuardServer/structure.h"
#include "loggers/network_logger.h"

void wireguardserverTunnelUpStreamFinish(tunnel_t *t, line_t *line)
{
    if (UNLIKELY(tunnelchainIsWorkerPacketLine(t->chain, line)))
    {
        LOGF("WireGuardServer: unexpected upstream Finish on worker packet line %d", workerWIDForLog(lineGetWID(line)));
        abortProgramNow(1);
    }
    /* This borrowed ingress has no onward side on its normal line. */
    wireguardserverDetachIngress(t, line);
}
