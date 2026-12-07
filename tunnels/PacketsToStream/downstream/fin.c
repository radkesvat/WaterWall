#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamTunnelDownStreamFinish(tunnel_t *t, line_t *l)
{
    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    if (UNLIKELY(l == packet_line))
    {
        LOGF("PacketsToStream: unexpected downstream Finish on worker packet line %d", workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }

    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    // Local close detaches the carrier before notifying next, which cannot reflect Finish.
    if (UNLIKELY(ls->line != l))
    {
        LOGF("PacketsToStream: downstream Finish did not target the attached output stream");
        abortProgramNow(1);
    }

    LOGD("PacketsToStream: got fin, recreating line");
    packetstostreamResetOutputLineState(t, packet_line, ls);
    lineDestroy(l);
    packetstostreamScheduleRecreateOutputLine(t, packet_line, ls);
}
