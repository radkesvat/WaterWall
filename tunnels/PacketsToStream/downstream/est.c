#include "structure.h"

#include "loggers/network_logger.h"

void packetstostreamTunnelDownStreamEst(tunnel_t *t, line_t *l)
{
    line_t                         *packet_line = tunnelchainGetWorkerPacketLine(tunnelGetChain(t), lineGetWID(l));
    const packetstostream_lstate_t *ls          = lineGetState(packet_line, t);
    assert(ls->line == l);
    discard ls;

    discard lineCallWithRef(packet_line, tunnelPrevDownStreamEst, t);
}
