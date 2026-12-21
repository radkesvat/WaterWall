#include "structure.h"

#include "loggers/network_logger.h"

void ctpTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    if (UNLIKELY(ctpLineIsPacketLine(t, l)))
    {
        LOGF("ConnectionToPackets: unexpected upstream Finish on the packet line");
        abortProgramNow(1);
        return;
    }

    // The borrowed line ends here. Only detached TCP drain state may
    // outlive this Finish, and the sender gets no reflected event.
    ctpReleaseCarrier(t, l);
}
