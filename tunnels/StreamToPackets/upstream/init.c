#include "structure.h"

#include "loggers/network_logger.h"

void streamtopacketsTunnelUpstreamInit(tunnel_t *t, line_t *l)
{
    streamtopackets_lstate_t *line_ls = lineGetState(l, t);

    streamtopacketsLinestateInitialize(line_ls, lineGetBufferPool(l));

    /*
     * Registration alone neither changes the active source nor makes this line
     * selectable: it stays a candidate until it produces a valid IPv4 packet or a
     * valid sensitive-mode heartbeat.
     */
    if (UNLIKELY(! streamtopacketsRegisterCandidateLine(t, l)))
    {
        tunnelCloseFrom(t, l, streamtopacketsRetireLine);
        return;
    }

    // A selected write may originate on another worker. Its registry token
    // names this immutable route until Finish retires the association.
    line_ls->writer.route = lineCapturePayloadRoute(l);
    tunnelPrevDownstreamEst(t, l);
}
