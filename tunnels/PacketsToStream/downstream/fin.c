#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    line_t *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    if (UNLIKELY(l == packet_line))
    {
        LOGF("PacketsToStream: unexpected downstream Finish on worker packet line %d", workerWIDForLog(lineGetWID(l)));
        abortProgramNow(1);
    }

    packetstostream_lstate_t *ls = lineGetState(packet_line, t);
    // A competing incoming Finish can win over a pending local close.
    if (UNLIKELY(ls->line != l))
    {
        LOGF("PacketsToStream: downstream Finish did not target the attached output stream");
        abortProgramNow(1);
    }

    discard wloopDeferCancel(getCurrentWorkerLoop(), &ls->read_wake);
    if (ls->record || tunnelInputHasItem(t, l, false))
        packetstostreamFinishRead(t, l);
    // The registered cleanup schedules replacement after this Finish or Abort.
}
