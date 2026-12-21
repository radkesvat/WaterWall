#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamTunnelDownstreamResume(tunnel_t *t, line_t *l)
{
    line_t                 *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    packetstostream_lstate_t *ls        = lineGetState(packet_line, t);

    assert(ls->line == l);
    if (ls->paused)
        packetstostreamResumePacketSource(t, packet_line, ls);
}
